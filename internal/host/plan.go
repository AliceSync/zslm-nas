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

// Derive the options for the browser from the same constraints as commits.
// Data is the theoretical number of disks before metadata and reserved space.
type Layout struct {
	Level string `json:"level"`
	Data  int    `json:"data"`
}

func availableLayouts(f *Features, maxDisks int) map[int][]Layout {
	if f == nil {
		return nil
	}
	out := make(map[int][]Layout)
	for _, level := range []string{"single", "1", "5", "6", "10", "zfs", "zfs-mirror", "zfs-raidz1", "zfs-raidz2"} {
		if backendAvailable(level, *f) != nil {
			continue
		}
		for n := 1; n <= min(maxDisks, 16); n++ {
			if count := dataDisks(level, n); count != 0 {
				out[n] = append(out[n], Layout{level, count})
			}
		}
	}
	return out
}

func dataDisks(level string, n int) int {
	if n < 1 || n > 16 {
		return 0
	}
	data := 0
	switch level {
	case "single", "zfs":
		if n == 1 {
			data = 1
		}
	case "1", "zfs-mirror":
		if n == 2 {
			data = 1
		}
	case "5", "zfs-raidz1":
		if n >= 3 {
			data = n - 1
		}
	case "6", "zfs-raidz2":
		if n >= 4 {
			data = n - 2
		}
	case "10":
		if n >= 4 && n%2 == 0 {
			data = n / 2
		}
	}
	return data
}

func selectDisks(req Request, disks []Disk) ([]Disk, int64, error) {
	if !volumeName.MatchString(req.Name) || req.Name == "local" || strings.HasPrefix(req.Name, "md") && digits.MatchString(req.Name[2:]) {
		return nil, 0, errors.New("卷名须为小写字母开头的 1 至 15 位小写字母、数字或下划线，local 和 md 数字名称保留")
	}
	n := len(req.Disks)
	data := dataDisks(req.Level, n)
	if data == 0 {
		return nil, 0, errors.New("单盘需 1 盘，镜像需 2 盘，单校验至少 3 盘，双校验至少 4 盘，RAID 10 至少 4 盘且为偶数，最多 16 盘")
	}
	selected := make([]Disk, 0, n)
	for _, d := range disks {
		if !slices.Contains(req.Disks, d.Name) {
			continue
		}
		if !driveName.MatchString(d.Name) || d.Blocked != "" || d.Serial == "" && d.WWN == "" || len(d.Mounts) > 0 || d.FSType != "" || !deviceNumber.MatchString(d.Device) || !digits.MatchString(d.Sequence) || d.Size < 1<<30 || d.Size > 1<<58 || d.Sector != 512 && d.Sector != 4096 {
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
	return selected, selected[0].Size * int64(data), nil
}

func (p *planner) preview(req Request, disks []Disk, now time.Time) (Plan, error) {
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
	plan := Plan{Name: req.Name, Level: req.Level, Disks: selected, Capacity: size,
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
	r := Request{Name: old.Name, Level: old.Level}
	for _, d := range old.Disks {
		r.Disks = append(r.Disks, d.Name)
	}
	disks, _, e := selectDisks(r, current)
	if e != nil || !reflect.DeepEqual(old.Disks, disks) {
		return Plan{}, errPlan
	}
	return old, nil
}
