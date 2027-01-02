package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Removal tickets are intentionally independent of creation tickets. The
// caller supplies neither a device path nor a filesystem or array UUID.
type removal struct {
	Plan
	UUID, FSID, Source, Action string
}
type removals map[string]removal

func (t *removals) authorize(now time.Time, r Request, v Volume, disks []Disk, source string) (*Plan, error) {
	reclaim := r.Op == "reclaim" || r.Op == "reclaim-plan"
	raw := reclaim && v.Name == "" && v.Level == "raw"
	if r.Owner == "" || v.Name != r.Name || !raw && !volumeName.MatchString(v.Name) || v.Name == "local" || len(disks) == 0 || reclaim && (v.Active || v.Mounted) || !reclaim && (!v.Mounted || v.Stage != "ready" || v.Protection != "") {
		return nil, errPlan
	}
	if r.Op == "delete-plan" || r.Op == "destroy-plan" || r.Op == "reclaim-plan" {
		verb := strings.TrimSuffix(r.Op, "-plan")
		if *t == nil {
			*t = removals{}
		}
		for k, p := range *t {
			if !now.Before(p.Expires) || p.owner == r.Owner {
				delete(*t, k)
			}
		}
		if len(*t) >= 64 {
			return nil, errPlan
		}
		label := v.Name
		if raw {
			label = disks[0].Name
		}
		p := Plan{Name: r.Name, Filesystem: v.format(), Level: v.Level, Disks: slices.Clone(disks), Token: secure.Random(32), Phrase: strings.ToUpper(verb) + " " + label + " " + strings.ToUpper(secure.Random(3)), Expires: now.Add(2 * time.Minute), owner: r.Owner}
		(*t)[p.Token] = removal{p, v.UUID, v.FSID, source, verb}
		return &p, nil
	}
	prev, ok := (*t)[r.Token]
	delete(*t, r.Token)
	if (r.Op != "delete" && r.Op != "destroy" && r.Op != "reclaim") || prev.Action != r.Op || !ok || prev.owner != r.Owner || prev.Name != v.Name || prev.Phrase != r.Confirm || !now.Before(prev.Expires) || prev.Level != v.Level || prev.UUID != v.UUID || prev.FSID != v.FSID || prev.Source != source || !reflect.DeepEqual(prev.Disks, disks) {
		return nil, errPlan
	}
	return nil, nil
}

var errNotEmpty = errors.New("请先移走文件，清空对应回收站并结束未完成的上传")

func emptyContents(dir string) error {
	root, e := os.Lstat(dir)
	if e != nil || !root.IsDir() {
		return errNotEmpty
	}
	children, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, d := range children {
		if !d.IsDir() {
			return errNotEmpty
		}
		p := filepath.Join(dir, d.Name())
		switch d.Name() {
		case "data":
		case "system":
			if !emptyAppTree(p, 4) {
				return errors.New("池中仍有应用、容器或虚拟机私有数据，请先核对并保留备份")
			}
		case "vm-images":
			if !empty(p) {
				return errors.New("存储池仍有虚拟机镜像，请先检查归属")
			}
		case "addon-data", "app-config", "app-data":
			if !emptyAppTree(p, 3) {
				return errors.New("请核对并转移该卷上遗留的应用数据")
			}
		case "lost+found":
			if !empty(p) {
				return errors.New("请先处理 lost+found 中恢复的文件")
			}
		default:
			return errNotEmpty
		}
	}
	entries, e := os.ReadDir(filepath.Join(dir, "data"))
	if e != nil {
		return e
	}
	for _, d := range entries {
		if d.IsDir() && d.Name() == "user" && emptyAppTree(filepath.Join(dir, "data", "user"), 1) {
			continue
		}
		if !d.IsDir() || d.Name() != "system" && d.Name() != ".zslmnas-trash" && d.Name() != ".zslmnas-staging" || !empty(filepath.Join(dir, "data", d.Name())) {
			return errNotEmpty
		}
	}
	return nil
}

// Empty container directories left by a verified app migration are allowed.
// Every other entry, including symlinks and incomplete copies, prevents removal.
func emptyAppTree(dir string, depth int) bool {
	children, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, d := range children {
		if depth <= 0 || !d.IsDir() || !emptyAppTree(filepath.Join(dir, d.Name()), depth-1) {
			return false
		}
	}
	return true
}

// MD can briefly report write-pending while persisting the last directory
// update. Re-read that transition, never treat it as permission to remove.
func retirementArray(ctx context.Context, v Volume, read func() []Array) (Array, error) {
	for attempt := 0; ; attempt++ {
		a, e := findArray(v, read())
		if e != nil {
			return Array{}, errors.New("阵列身份缺失或冲突，无法移除")
		}
		if a.State == "write-pending" && a.Sync == "idle" && a.Degraded == 0 && attempt < 12 {
			select {
			case <-ctx.Done():
				return Array{}, ctx.Err()
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		if mountCandidate(v, a) != nil || a.Sync != "idle" || a.Degraded != 0 {
			return Array{}, fmt.Errorf("阵列未就绪（状态 %s，同步 %s，降级 %d），请核对成员和同步进度后重试", a.State, a.Sync, a.Degraded)
		}
		return a, nil
	}
}
func (m *Machine) removable(ctx context.Context, v Volume, operation string) ([]Disk, string, error) {
	if v.Stage != "ready" || !v.Mounted || v.Protection != "" || v.IdentityIssue != "" || v.Name == "local" {
		return nil, "", errors.New("只能移除健康、已挂载且无依赖的受管存储池")
	}
	if err := exportDependency(v.Name); err != nil {
		return nil, "", err
	}
	if smartRisk(v, m.healthReport(false)) != "" {
		return nil, "", errIdentity
	}
	dir := filepath.Join(m.volumes, v.Name)
	if operation == "delete" || operation == "delete-plan" {
		if err := emptyContents(dir); err != nil {
			return nil, "", err
		}
	}
	disks, err := m.resolve(ctx, v)
	if err != nil {
		return nil, "", err
	}
	for _, d := range disks {
		for _, pt := range d.Mounts {
			if pt != dir {
				return nil, "", errIdentity
			}
		}
	}
	fs, source := v.format(), ""
	switch {
	case isZFS(v.Level):
		fs, source = "zfs", poolName(v.Name)
		if err = m.zfsIdle(ctx, v, disks, operation == "unmount"); err != nil {
			return nil, "", err
		}
	case v.Level == "single":
		if len(disks) != 1 || !empty("/sys/class/block/"+disks[0].Name+"/holders") {
			return nil, "", errIdentity
		}
		source = "/dev/" + disks[0].Name
	default:
		a, e := retirementArray(ctx, v, readArrays)
		if e != nil {
			return nil, "", e
		}
		if !empty("/sys/class/block/" + a.Device + "/holders") {
			return nil, "", errors.New("阵列仍由其他块设备使用，无法移除")
		}
		if _, err = identify(v.Disks, a.Disks, disks); err != nil {
			return nil, "", err
		}
		source = "/dev/" + a.Device
	}
	if blockFormat(fs) {
		id, err := m.filesystemID(ctx, source, fs)
		if err != nil || id != v.FSID {
			return nil, "", errFSID
		}
	}
	if !mountSource(dir, fs, source, false) || !generationUnchanged(disks) {
		return nil, "", errIdentity
	}
	return disks, source, nil
}

// A snapshot, child dataset or maintenance job may have appeared since the
// preview. Check here and once more after unmount, immediately before destroy.
func (m *Machine) zfsCanRetire(ctx context.Context, v Volume, disks []Disk) error {
	return m.zfsIdle(ctx, v, disks, false)
}

// Offline preserves the whole pool, including snapshots. A child volume
// could still be in use and must block both export and destruction.
func (m *Machine) zfsIdle(ctx context.Context, v Volume, disks []Disk, exportOnly bool) error {
	if _, err := m.zfsCheck(ctx, v, disks); err != nil {
		return err
	}
	name := poolName(v.Name)
	status, err := m.r.run(ctx, 15*time.Second, nil, zpool, "status", "-LP", name)
	raw := string(status)
	if _, ok := zfsStatus(raw, v, disks); err != nil || !ok || strings.Contains(raw, "in progress") || strings.Contains(raw, " paused") {
		return errors.New("ZFS 正在维护或无法确认空闲")
	}
	kinds := "all"
	if exportOnly {
		kinds = "filesystem,volume"
	}
	list, err := m.r.run(ctx, 15*time.Second, nil, zfs, "list", "-H", "-r", "-t", kinds, "-o", "name", name)
	if err != nil || strings.TrimSpace(string(list)) != name {
		if exportOnly {
			return errors.New("存在 ZFS 子数据集、卷或无法核实使用状态，已停止卸载")
		}
		return errors.New("请先核对 ZFS 子数据集和快照")
	}
	return nil
}

func (m *Machine) removeVolume(ctx context.Context, r Request) (Reply, error) {
	if !volumeName.MatchString(r.Name) || r.Name == "local" {
		return Reply{}, errPlan
	}
	records, err := m.records()
	if err != nil {
		return Reply{}, err
	}
	i := slices.IndexFunc(records, func(v Volume) bool { return v.Name == r.Name })
	if i < 0 {
		return Reply{}, errPlan
	}
	v := records[i]
	if v.Replacement != nil {
		return Reply{}, errRebuilding
	}
	if v.Name != "" {
		if err := m.fsAllowed(ctx, v, false); err != nil {
			return Reply{}, err
		}
	}
	disks, source, err := m.removable(ctx, v, r.Op)
	if err != nil {
		return Reply{}, err
	}
	if isZFS(v.Level) {
		for _, d := range disks {
			if !wholeZFS(d) {
				return Reply{}, errors.New("ZFS 不是系统创建的整盘分区布局，拒绝销毁")
			}
		}
	}
	plan, err := m.removals.authorize(time.Now(), r, v, disks, source)
	if err != nil || plan != nil {
		return Reply{Plan: plan}, err
	}
	if ctx.Err() != nil {
		return Reply{}, ctx.Err()
	}
	op, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return Reply{}, m.retire(op, v, disks, source, r.Op == "delete")
}
func (m *Machine) retire(ctx context.Context, v Volume, disks []Disk, src string, requireEmpty bool) error {
	dir := filepath.Join(m.volumes, v.Name)
	if err := m.registry.Revoke(v.Name); err != nil {
		return err
	}
	defer func() {
		if v.Stage == "ready" {
			_ = m.attach(ctx, v)
		}
	}()
	if requireEmpty {
		if err := emptyContents(dir); err != nil {
			return err
		}
	}
	if !generationUnchanged(disks) {
		return errIdentity
	}
	v.Stage = "retiring"
	v.Mounted = false
	record := m.recordFile(v.Name)
	if err := secure.Save(record, v); err != nil {
		v.Stage = "ready"
		return err
	}
	if _, err := m.r.run(ctx, time.Minute, nil, umount, "-i", dir); err != nil {
		v.Stage = "ready"
		if e := secure.Save(record, v); e != nil {
			v.Stage = "retiring"
			return e
		}
		return errors.New("卸载失败，请先关闭所有使用该卷的文件、共享和任务")
	}
	if _, ok := mountInfo(dir); ok || !generationUnchanged(disks) {
		return errIdentity
	}
	if isZFS(v.Level) {
		if err := m.zfsCanRetire(ctx, v, disks); err != nil {
			return err
		}
		if !generationUnchanged(disks) {
			return errIdentity
		}
		for _, d := range disks {
			if !wholeZFS(d) {
				return errIdentity
			}
		}
		if _, err := m.r.run(ctx, time.Minute, nil, zpool, "destroy", poolName(v.Name)); err != nil {
			return err
		}
		for _, d := range disks {
			if err := m.clearZFS(ctx, d); err != nil {
				return err
			}
		}
	} else {
		id, err := m.filesystemID(ctx, src, v.format())
		if err != nil || id != v.FSID {
			return errFSID
		}
		if v.Level != "single" {
			a, e := findArray(v, readArrays())
			if e != nil || src != "/dev/"+a.Device || mountCandidate(v, a) != nil || a.Sync != "idle" {
				return errIdentity
			}
			if _, err = identify(v.Disks, a.Disks, disks); err != nil {
				return err
			}
		}
		if !generationUnchanged(disks) {
			return errIdentity
		}
		// Removing a signature is not a secure erase. No forced, lazy or
		// recursive unmount and no signature removal outside this exact target.
		if _, err = m.r.run(ctx, time.Minute, nil, wipefs, "--lock=yes", "--all", "--types", v.format(), src); err != nil {
			return err
		}
		if err := noSignatures(ctx, m.r, src); err != nil {
			return err
		}
		if v.Level != "single" {
			if !generationUnchanged(disks) {
				return errIdentity
			}
			if _, err = m.r.run(ctx, time.Minute, nil, mdadm, "--stop", src); err != nil {
				return err
			}
			for _, d := range disks {
				if !generationUnchanged(disks) || !empty("/sys/class/block/"+d.Name+"/holders") {
					return errIdentity
				}
				dev := "/dev/" + d.Name
				raw, err := m.r.run(ctx, 15*time.Second, nil, mdadm, "--examine", "--export", dev)
				if err != nil || !mdSignature(string(raw), v.UUID) {
					return errIdentity
				}
				if _, err = m.r.run(ctx, 30*time.Second, nil, mdadm, "--zero-superblock", dev); err != nil {
					return err
				}
			}
		}
	}
	if err := m.releaseMembers(ctx, disks); err != nil {
		return err
	}
	if err := os.Remove(dir); err != nil {
		return err
	}
	return m.archive(v)
}
func (m *Machine) archive(v Volume) error {
	record := m.recordFile(v.Name)
	v.Stage = "retired"
	if err := os.Remove(m.guardFile(v.Name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := secure.Save(record, v); err != nil {
		return err
	}
	if err := os.Rename(record, filepath.Join(m.db, "retired-"+v.Name+"-"+secure.Random(12)+".json")); err != nil {
		return err
	}
	file, err := os.Open(m.db)
	if err != nil {
		return err
	}
	defer file.Close()
	m.identityIssues.Delete(v.Name)
	m.poolStates.Delete(v.Name)
	return file.Sync()
}

func mdSignature(raw, id string) bool {
	if !uuid.MatchString(id) {
		return false
	}
	found := false
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "MD_UUID="); ok {
			if found || !strings.EqualFold(strings.ReplaceAll(v, ":", ""), strings.ReplaceAll(id, "-", "")) {
				return false
			}
			found = true
		}
	}
	return found
}
