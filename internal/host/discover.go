package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// The discovery endpoint runs only on explicit request. It does not
// assemble, import, mount, repair or write any filesystem.
type FoundPool struct {
	Volume
	Device string `json:"device"`
	Token  string `json:"token,omitempty"`
	Issue  string `json:"issue,omitempty"`
}

func probeFields(raw string) (map[string]string, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, errIdentity
		}
		if _, seen := fields[k]; seen {
			return nil, errIdentity
		}
		fields[k] = v
	}
	return fields, nil
}

func (m *Machine) probe(ctx context.Context, name string) (map[string]string, error) {
	b, e := m.r.run(ctx, 12*time.Second, nil, blkid, "-p", "-o", "export", "/dev/"+name)
	if e != nil {
		return nil, e
	}
	return probeFields(string(b))
}

func importName(name string) bool {
	return volumeName.MatchString(name) && name != "local" && !(strings.HasPrefix(name, "md") && digits.MatchString(name[2:]))
}

func mdOrigin(raw string, a Array, name string) bool {
	f, e := probeFields(raw)
	if e != nil || !mdSignature(raw, a.UUID) || f["MD_LEVEL"] != a.Level || f["MD_METADATA"] != "1.2" || f["MD_DEVICES"] != fmt.Sprint(len(a.Disks)) {
		return false
	}
	_, n, ok := strings.Cut(f["MD_NAME"], ":")
	if !ok {
		n = f["MD_NAME"]
	}
	return n == "gn_"+name
}

func (m *Machine) existingBlock(ctx context.Context, a *Array, ds []Disk) (FoundPool, error) {
	f := FoundPool{Volume: Volume{Disks: ds, Level: "single"}}
	if len(ds) == 0 {
		return f, errIdentity
	}
	f.Device = ds[0].Name
	if a != nil {
		f.Device = a.Device
		f.Level = strings.TrimPrefix(a.Level, "raid")
		f.UUID = a.UUID
		if !mdName.MatchString(a.Device) || !uuid.MatchString(a.UUID) || a.Sync != "idle" || a.Degraded != 0 || !a.WritableState() ||
			!isMD(f.Level) || dataDisks(f.Level, len(ds)) == 0 || a.Size <= 0 ||
			!empty("/sys/class/block/"+a.Device+"/holders") {
			return f, errors.New("阵列成员不完整、同步中、已被占用或不支持此类型")
		}
		if _, e := identify(ds, a.Disks, ds); e != nil {
			return f, e
		}
		for _, d := range ds {
			holders, e := os.ReadDir("/sys/class/block/" + d.Name + "/holders")
			if e != nil || len(holders) != 1 || holders[0].Name() != a.Device {
				return f, errIdentity
			}
		}
	} else if len(ds) != 1 || !empty("/sys/class/block/"+f.Device+"/holders") {
		return f, errIdentity
	}
	info, e := m.probe(ctx, f.Device)
	if e != nil || !blockFormat(info["TYPE"]) || validFormat(f.Level, info["TYPE"], info["LABEL"]) != nil || !uuid.MatchString(info["UUID"]) || info["PTTYPE"] != "" || !importName(info["LABEL"]) {
		return f, errors.New("缺少可验证的作死Nas 文件系统标签或 UUID")
	}
	f.Name, f.FSID, f.Filesystem = info["LABEL"], info["UUID"], info["TYPE"]
	if a != nil {
		detail, e := m.r.run(ctx, 15*time.Second, nil, mdadm, "--detail", "--export", "/dev/"+a.Device)
		if e != nil || !mdOrigin(string(detail), *a, f.Name) {
			return f, errors.New("MD 身份、名称或级别与原卷不一致")
		}
	}
	return f, nil
}

func (m *Machine) foundPools(ctx context.Context) ([]FoundPool, error) {
	disks, e := readDisks(ctx, m.r)
	if e != nil {
		return nil, e
	}
	vs, e := m.savedVolumes()
	if e != nil {
		return nil, e
	}
	if e = reserveRecorded(vs, disks); e != nil {
		return nil, e
	}
	var found []FoundPool
	md := map[string][]Disk{}
	zset := map[string]int{}
	for _, d := range disks {
		if d.candidate == "" || slices.ContainsFunc(vs, func(v Volume) bool {
			return slices.ContainsFunc(v.Disks, func(old Disk) bool { return overlaps(old, d) })
		}) {
			continue
		}
		if _, state := resolveMember(d, disks); state != "matched" {
			continue
		}
		switch d.candidate {
		case "single":
			f, err := m.existingBlock(ctx, nil, []Disk{d})
			if err != nil {
				f.Issue = err.Error()
			}
			found = append(found, f)
		case "zfs":
			info, err := m.probe(ctx, zfsPartition(d.Name))
			label := info["LABEL"]
			name, ok := strings.CutPrefix(label, "zslm_")
			id := info["UUID"]
			if err != nil || !ok || !importName(name) || !guid(id) || info["TYPE"] != "zfs_member" || !wholeZFS(d) {
				continue
			}
			key := label + "/" + id
			i, ok := zset[key]
			if !ok {
				i = len(found)
				zset[key] = i
				found = append(found, FoundPool{Volume: Volume{Name: name, UUID: id, Level: "zfs-auto", Filesystem: "zfs"}, Device: label})
			}
			found[i].Disks = append(found[i].Disks, d)
			if !zfsAvailable() {
				found[i].Issue = "请先安装 OpenZFS 并检查内核模块和导入保护"
			}
		default:
			md[d.candidate] = append(md[d.candidate], d)
		}
	}
	for _, a := range readArrays() {
		if len(md[a.Device]) == 0 {
			continue
		}
		f, err := m.existingBlock(ctx, &a, md[a.Device])
		if err != nil {
			f.Issue = err.Error()
		}
		found = append(found, f)
	}
	for i := range found {
		f := &found[i]
		if f.Issue != "" {
			continue
		}
		if !importName(f.Name) || len(f.Disks) > 16 || !generationUnchanged(f.Disks) || absent(m.recordFile(f.Name), filepath.Join(m.volumes, f.Name)) != nil || m.protected(f.Name) != "" || m.registry.HasMarker(f.Name) {
			f.Issue = "名称已占用、保护记录尚存或设备已改变"
		}
		for j, g := range found {
			if i != j && samePool(f.Volume, g.Volume) {
				f.Issue = "待接管的卷名或标识重复"
			}
		}
		for _, v := range vs {
			if samePool(f.Volume, v) {
				f.Issue = "与已登记卷身份冲突"
			}
		}
		if risk := smartRisk(f.Volume, m.healthReport(false)); risk != "" {
			f.Issue = risk
		}
	}
	return found, ctx.Err()
}
func samePool(a, b Volume) bool {
	return a.Name == b.Name || a.UUID != "" && a.UUID == b.UUID || a.FSID != "" && a.FSID == b.FSID
}

func foundToken(owner string, f FoundPool) string {
	if owner == "" || f.Issue != "" {
		return ""
	}
	f.Token = ""
	b, _ := json.Marshal(f)
	return secure.Digest(owner + "\n" + string(b))
}

func (m *Machine) discover(ctx context.Context, r Request) (Reply, error) {
	if r.Owner == "" {
		return Reply{}, errPlan
	}
	found, err := m.foundPools(ctx)
	if err != nil {
		return Reply{}, err
	}
	for i := range found {
		f := &found[i]
		f.Token = foundToken(r.Owner, *f)
		if r.Op == "adopt" && r.Token != "" && r.Token == f.Token && r.Name == f.Name {
			op, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			return Reply{}, m.adoptPool(op, *f)
		}
	}
	if r.Op != "discover" {
		return Reply{}, errPlan
	}
	return Reply{Found: found}, nil
}

// No m.create, mkfs, --force, recursive chown, or adoption of a generic
// filesystem. The existing data directory must pass the normal checks.
func (m *Machine) adoptPool(ctx context.Context, f FoundPool) (err error) {
	v := f.Volume
	v.Stage = "adopting"
	v.Created = time.Now().UTC()
	if !generationUnchanged(v.Disks) || f.Issue != "" || !importName(v.Name) {
		return errIdentity
	}
	dir := filepath.Join(m.volumes, v.Name)
	if absent(m.recordFile(v.Name), dir) != nil {
		return errPlan
	}
	// Reserve the mountpoint before importing a ZFS pool. A read-only or
	// full system disk must not leave an unregistered pool imported.
	if err = os.Mkdir(dir, 0755); err != nil {
		return err
	}
	imported := false
	defer func() {
		if err == nil || absent(m.recordFile(v.Name)) != nil {
			return
		}
		if _, mounted := mountInfo(dir); mounted {
			kind, source := v.format(), "/dev/"+f.Device
			if imported {
				kind, source = "zfs", poolName(v.Name)
			}
			if !mountSource(dir, kind, source, false) {
				err = fmt.Errorf("%w，挂载身份已变化，停止回退", err)
				return
			}
			if _, e := m.r.run(context.WithoutCancel(ctx), 45*time.Second, nil, umount, "-i", dir); e != nil {
				err = fmt.Errorf("%w，试挂载点仍占用", err)
				return
			}
		}
		if imported {
			err = errors.Join(err, m.exportImported(ctx, v))
		}
		if e := os.Remove(dir); e != nil && !os.IsNotExist(e) {
			err = fmt.Errorf("%w，临时挂载点未清理", err)
		}
	}()
	if v.Level == "zfs-auto" {
		if err = m.adoptZFS(ctx, &v); err != nil {
			return err
		}
		imported = true
	}
	return m.attach(ctx, v)
}

func (m *Machine) exportImported(ctx context.Context, v Volume) error {
	cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 80*time.Second)
	defer done()
	n := poolName(v.Name)
	if id, e := m.readGUID(cleanup, zpool, n); e != nil || id != v.UUID {
		return errors.New("临时导入的 ZFS 身份无法复核，请核对主机状态")
	}
	if _, err := m.r.run(cleanup, time.Minute, nil, zpool, "export", n); err != nil {
		return fmt.Errorf("临时导入的 ZFS 仍在占用，请核对主机状态：%w", err)
	}
	return nil
}

func (m *Machine) adoptZFS(ctx context.Context, v *Volume) (err error) {
	n := poolName(v.Name)
	if !guid(v.UUID) || !zfsAvailable() {
		return errIdentity
	}
	if _, e := m.readGUID(ctx, zpool, n); e == nil {
		return errors.New("同名 ZFS 已由主机导入，请先检查使用情况")
	}
	args := []string{"import", "-N", "-o", "cachefile=none"}
	for _, d := range v.Disks {
		if !wholeZFS(d) || len(d.Mounts) > 0 {
			return errIdentity
		}
		args = append(args, "-d", "/dev/"+zfsPartition(d.Name))
	}
	if _, err = m.r.run(ctx, time.Minute, nil, zpool, append(args, v.UUID)...); err != nil {
		return fmt.Errorf("未能安全导入 ZFS，不会强制接管：%w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, m.exportImported(ctx, *v))
		}
	}()
	if v.FSID, err = m.readGUID(ctx, zfs, n); err != nil {
		return err
	}
	raw, err := m.r.run(ctx, 15*time.Second, nil, zpool, "status", "-LP", n)
	if err != nil {
		return err
	}
	for _, rule := range layoutRules {
		level := rule.level
		if !isZFS(level) {
			continue
		}
		if dataDisks(level, len(v.Disks)) == 0 {
			continue
		}
		v.Level = level
		if _, ok := zfsStatus(string(raw), *v, v.Disks); ok {
			list, e := m.r.run(ctx, 15*time.Second, nil, zfs, "list", "-H", "-r", "-t", "filesystem,volume", "-o", "name", n)
			if e != nil || strings.TrimSpace(string(list)) != n {
				return errors.New("存在子数据集或卷，拒绝自动接管")
			}
			_, err = m.zfsCheck(ctx, *v, v.Disks)
			return err
		}
	}
	return errors.New("不支持此 ZFS 拓扑或成员未全部在线")
}
