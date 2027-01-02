package host

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

var (
	volumeName   = regexp.MustCompile("^[a-z][a-z0-9_]{0,14}$")
	driveName    = regexp.MustCompile("^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)$")
	mdName       = regexp.MustCompile("^md[0-9]+$")
	deviceNumber = regexp.MustCompile("^[0-9]+:[0-9]+$")
	digits       = regexp.MustCompile("^[0-9]+$")
	uuid         = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
)
var errPlan = errors.New("计划已失效、确认短语不匹配或设备已改变，请重新扫描")

type planner struct {
	mu    sync.Mutex
	plans map[string]Plan
}

// The same layout table gates planning, creation and import. Half units
// preserve the exact capacity of two-replica RAID10 on an odd disk count.
type layoutRule struct {
	level    string
	min, max int
	parity   int
}

var layoutRules = []layoutRule{
	{"single", 1, 1, 0}, {"1", 2, 16, 0}, {"5", 3, 16, 1}, {"6", 4, 16, 2},
	{"10", 2, 16, 0}, {"4", 3, 16, 1}, {"0", 2, 16, 0},
	{"zfs", 1, 1, 0}, {"zfs-mirror", 2, 16, 0}, {"zfs-raidz1", 2, 16, 1},
	{"zfs-raidz2", 3, 16, 2}, {"zfs-raidz3", 4, 16, 3}, {"zfs-stripe", 2, 16, 0},
}

type Layout struct {
	Level string  `json:"level"`
	Data  float64 `json:"data"`
}

func availableLayouts(f *Features, maxDisks int) map[int][]Layout {
	if f == nil {
		return nil
	}
	out := make(map[int][]Layout)
	for _, r := range layoutRules {
		if backendAvailable(r.level, *f) != nil {
			continue
		}
		for n := r.min; n <= min(maxDisks, r.max); n++ {
			out[n] = append(out[n], Layout{r.level, dataDisks(r.level, n)})
		}
	}
	return out
}
func dataDisks(level string, n int) float64 {
	for _, rule := range layoutRules {
		if rule.level != level || n < rule.min || n > rule.max {
			continue
		}
		switch level {
		case "1", "zfs-mirror":
			return 1
		case "10":
			return float64(n) / 2
		default:
			return float64(n - rule.parity)
		}
	}
	return 0
}

func selectDisks(req Request, disks []Disk) ([]Disk, int64, error) {
	if !volumeName.MatchString(req.Name) || req.Name == "local" || strings.HasPrefix(req.Name, "md") && digits.MatchString(req.Name[2:]) {
		return nil, 0, errors.New("卷名须为小写字母开头的 1 至 15 位小写字母、数字或下划线，local 和 md 数字名称保留")
	}
	if e := validFormat(req.Level, req.Filesystem, req.Name); e != nil {
		return nil, 0, e
	}
	n := len(req.Disks)
	data := dataDisks(req.Level, n)
	if data == 0 {
		return nil, 0, errors.New("磁盘数量不适用于所选布局。请按设备清单选择 1 至 16 块磁盘及对应的可用布局")
	}
	selected := make([]Disk, 0, n)
	for _, d := range disks {
		if !slices.Contains(req.Disks, d.Name) {
			continue
		}
		if d.DataPartition != "" && req.Level != "single" {
			return nil, 0, errors.New("系统盘预留分区仅允许独立单盘存储池")
		}
		if !dataDevice(d) || d.Blocked != "" || d.Serial == "" && d.WWN == "" || len(d.Mounts) > 0 || d.FSType != "" || !deviceNumber.MatchString(d.Device) || !digits.MatchString(d.Sequence) || d.Size < 1<<30 || d.Size > 1<<58 || d.Sector != 512 && d.Sector != 4096 {
			return nil, 0, fmt.Errorf("拒绝使用设备 %s，状态或标识不符合要求", d.Name)
		}
		for _, other := range selected {
			if other.Name == d.Name || other.Device == d.Device || d.WWN != "" && other.WWN == d.WWN || d.Serial != "" && other.Serial == d.Serial {
				return nil, 0, errors.New("设备标识重复")
			}
			if other.Size != d.Size || other.Sector != d.Sector {
				return nil, 0, errors.New("为降低组阵列风险，成员容量及逻辑扇区必须完全一致")
			}
		}
		selected = append(selected, d)
	}
	if len(selected) != n {
		return nil, 0, errors.New("存在重复或未知磁盘")
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].Name < selected[j].Name })
	return selected, selected[0].Size / 2 * int64(2*data), nil
}

func (p *planner) preview(req Request, disks []Disk, now time.Time) (Plan, error) {
	if req.DisplayName != "" {
		if !validPoolLabel(req.DisplayName) {
			return Plan{}, errPoolLabel
		}
		if req.Name == "" {
			req.Name = "pool_" + secure.Random(5)
			if req.Filesystem == "xfs" {
				req.Name = "p_" + secure.Random(5)
			}
		}
	}
	selected, size, e := selectDisks(req, disks)
	if e != nil {
		return Plan{}, e
	}
	if req.Owner == "" {
		return Plan{}, errPlan
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.plans == nil {
		p.plans = make(map[string]Plan)
	}
	for id, x := range p.plans {
		if now.After(x.Expires) || x.owner == req.Owner {
			delete(p.plans, id)
		}
	}
	if len(p.plans) >= 64 {
		return Plan{}, errors.New("待确认计划过多")
	}
	plan := Plan{Filesystem: poolFormat(req.Level, req.Filesystem), Name: req.Name, DisplayName: req.DisplayName, Level: req.Level, Disks: selected, Capacity: size,
		Token: secure.Random(32), Phrase: fmt.Sprintf("ERASE %s %s", req.Name, strings.ToUpper(secure.Random(3))),
		Expires: now.Add(2 * time.Minute), owner: req.Owner}
	p.plans[plan.Token] = plan
	return plan, nil
}

// consume burns a ticket on the first attempt, including on mismatch.
func (p *planner) consume(req Request, current []Disk, now time.Time) (Plan, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	old, ok := p.plans[req.Token]
	delete(p.plans, req.Token)
	if !ok || old.owner != req.Owner || old.Phrase != req.Confirm || !now.Before(old.Expires) {
		return Plan{}, errPlan
	}
	r := Request{Filesystem: old.Filesystem, Name: old.Name, Level: old.Level}
	for _, d := range old.Disks {
		r.Disks = append(r.Disks, d.Name)
	}
	disks, _, e := selectDisks(r, current)
	if e != nil || !reflect.DeepEqual(old.Disks, disks) {
		return Plan{}, errPlan
	}
	return old, nil
}
