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
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Recovery is independent of discovery and mounting. The plan names only
// drives an administrator selected. Missing members and unselected members
// are never substituted or erased.
func reclaimSet(r Request, vs []Volume, inv []Disk, arrays []Array) (Volume, []Disk, *Array, error) {
	fail := func(reason string) (Volume, []Disk, *Array, error) { return Volume{}, nil, nil, errors.New(reason) }
	if len(r.Disks) < 1 || len(r.Disks) > 16 || r.Name == "local" || r.Name != "" && !volumeName.MatchString(r.Name) {
		return fail("请选择离线的成员磁盘")
	}
	v := Volume{Level: "raw"}
	if r.Name != "" {
		i := slices.IndexFunc(vs, func(v Volume) bool { return v.Name == r.Name })
		if i < 0 || vs[i].Mounted || vs[i].Active || vs[i].Replacement != nil {
			return fail("请先安全卸载此存储池")
		}
		v = vs[i]
	}
	var disks []Disk
	var md *Array
	for _, name := range r.Disks {
		k := slices.IndexFunc(inv, func(d Disk) bool { return d.Name == name })
		if k < 0 || slices.ContainsFunc(disks, func(d Disk) bool { return d.Name == name }) {
			return fail("磁盘缺失或重复")
		}
		d := inv[k]
		if _, state := resolveMember(d, inv); state != "matched" || len(d.Mounts) > 0 || d.reclaimKind == "" || d.reclaimKind == "missing-label" && !isZFS(v.Level) {
			return fail("磁盘正在使用、含有未知分区或无法确认硬件身份")
		}
		member := false
		for _, pool := range vs {
			if pool.Replacement != nil && overlaps(pool.Replacement.Disk, d) {
				return fail("所选磁盘已登记为重建目标")
			}
			for _, old := range pool.Disks {
				if !overlaps(old, d) {
					continue
				}
				cur, st := resolveMember(old, inv)
				if r.Name == "" || pool.Name != r.Name || st != "matched" || cur.Name != name || member {
					return fail("成员盘归属冲突，请从原池核对身份")
				}
				member = true
			}
		}
		if member != (r.Name != "") {
			return fail("所选磁盘不属于指定存储池")
		}
		for i := range arrays {
			a := &arrays[i]
			if !slices.Contains(a.Disks, name) {
				continue
			}
			if !mdName.MatchString(a.Device) || d.reclaimKind != a.Device || !uuid.MatchString(a.UUID) || md != nil && md != a ||
				a.Sync != "idle" && !(a.State == "inactive" && a.Sync == "") || r.Name != "" && (!isMD(v.Level) || v.UUID != "" && v.UUID != a.UUID || a.Level != "" && a.Level != "raid"+v.Level) {
				return fail("阵列仍在维护、归属不明或跨越多个阵列")
			}
			md = a
		}
		if mdName.MatchString(d.reclaimKind) && (md == nil || md.Device != d.reclaimKind || !slices.Contains(md.Disks, d.Name)) {
			return fail("阵列成员状态变化，请重新扫描")
		}
		disks = append(disks, d)
	}
	if md != nil {
		for _, member := range md.Disks {
			if slices.Contains(r.Disks, member) {
				continue
			}
			if r.Name == "" || !slices.ContainsFunc(v.Disks, func(d Disk) bool {
				cur, st := resolveMember(d, inv)
				return st == "matched" && cur.Name == member && len(cur.Mounts) == 0 && cur.reclaimKind == md.Device
			}) {
				return fail("阵列中还有未核验的磁盘。非托管阵列需要选择全部当前成员")
			}
		}
		for _, other := range vs {
			if other.Name != v.Name && other.UUID == md.UUID {
				return fail("阵列与其他受管存储池冲突")
			}
		}
	}
	return v, disks, md, nil
}

func exclusiveMD(a *Array) error {
	if a == nil {
		return nil
	}
	if !mdName.MatchString(a.Device) || !uuid.MatchString(a.UUID) || diskField(a.Device, "md/uuid") != a.UUID || !empty("/sys/class/block/"+a.Device+"/holders") {
		return errIdentity
	}
	list, err := os.ReadDir("/sys/class/block/" + a.Device + "/slaves")
	if err != nil || len(list) == 0 || len(list) != len(a.Disks) {
		return errIdentity
	}
	for _, d := range list {
		if !slices.Contains(a.Disks, d.Name()) {
			return errIdentity
		}
	}
	if action := diskField(a.Device, "md/sync_action"); action != "idle" && !(action == "" && (diskField(a.Device, "md/array_state") == "inactive" || a.Level == "raid0" && diskField(a.Device, "md/level") == "raid0" && diskField(a.Device, "md/raid_disks") == fmt.Sprint(len(list)))) {
		return errors.New("阵列正在同步或维护")
	}
	fd, e := syscall.Open("/dev/"+a.Device, syscall.O_RDONLY|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return fmt.Errorf("阵列仍被内核使用：%w", e)
	}
	return syscall.Close(fd)
}

// Re-probe signatures without trusting udev's cached type. A missing label
// is recoverable. An unknown partition table or a nested filesystem is not.
func (m *Machine) reclaimFingerprint(ctx context.Context, d Disk, assembled bool) (string, error) {
	if !generationUnchanged([]Disk{d}) {
		return "", errIdentity
	}
	z := d.reclaimKind == "zfs" || d.reclaimKind == "missing-label"
	if z && !wholeZFS(d) {
		return "", errIdentity
	}
	if !assembled {
		if !empty("/sys/class/block/" + d.Name + "/holders") {
			return "", errIdentity
		}
		f, e := openDrive(d, syscall.O_EXCL)
		if e != nil {
			return "", fmt.Errorf("%s 被文件系统、存储池或其他服务占用：%w", d.Name, e)
		}
		f.Close()
	}
	var parts = []string{d.Name}
	if z {
		parts = append(parts, zfsPartition(d.Name), strings.TrimSuffix(zfsPartition(d.Name), "1")+"9")
	}
	var tag strings.Builder
	for i, part := range parts {
		raw, e := m.r.run(ctx, 15*time.Second, nil, wipefs, "--no-act", "--json", "--output", "TYPE,OFFSET,UUID", "/dev/"+part)
		if e != nil {
			return "", e
		}
		var data struct {
			Signatures []struct{ Type, Offset, UUID string }
		}
		if json.Unmarshal(raw, &data) != nil || data.Signatures == nil {
			return "", errIdentity
		}
		for _, sig := range data.Signatures {
			ok := !z && i == 0 && slices.Contains([]string{"ext4", "xfs", "linux_raid_member", "zfs_member"}, sig.Type) ||
				z && i == 0 && (sig.Type == "gpt" || sig.Type == "PMBR") || z && i == 1 && sig.Type == "zfs_member"
			if !ok || sig.Offset == "" {
				return "", errors.New("发现无法归属的签名，请先核对磁盘布局")
			}
		}
		tag.WriteString(secure.Digest(string(raw)))
	}
	return tag.String(), nil
}

func (m *Machine) reclaim(ctx context.Context, r Request) (Reply, error) {
	if available("/usr/bin/udevadm") {
		if _, err := m.r.run(ctx, 20*time.Second, nil, "/usr/bin/udevadm", "settle", "--timeout=15"); err != nil {
			return Reply{}, err
		}
	}
	vs, e := m.records()
	if e != nil {
		return Reply{}, e
	}
	inv, e := readDisks(ctx, m.r)
	if e != nil {
		return Reply{}, e
	}
	v, ds, a, e := reclaimSet(r, vs, inv, readArrays())
	if e != nil {
		return Reply{}, e
	}
	if v.Replacement != nil {
		return Reply{}, errRebuilding
	}
	if v.Name != "" {
		if err := m.fsAllowed(ctx, v, false); err != nil {
			return Reply{}, err
		}
	}
	dir := filepath.Join(m.volumes, v.Name)
	checkDir := func() error {
		if v.Name == "" {
			return nil
		}
		if err := exportDependency(v.Name); err != nil {
			return err
		}
		if _, mounted := mountInfo(dir); mounted {
			return errors.New("存储池仍有挂载，请先安全卸载")
		}
		if st, err := os.Lstat(dir); !os.IsNotExist(err) && (err != nil || !st.IsDir() || !empty(dir)) {
			return errors.New("挂载点中另有文件或无法确认，请先核对")
		}
		return nil
	}
	if e = checkDir(); e != nil {
		return Reply{}, e
	}
	if e = exclusiveMD(a); e != nil {
		return Reply{}, e
	}
	var fingerprints []string
	for _, d := range ds {
		value, e := m.reclaimFingerprint(ctx, d, mdName.MatchString(d.reclaimKind))
		if e != nil {
			return Reply{}, e
		}
		fingerprints = append(fingerprints, value)
	}
	var mdProof any
	if a != nil {
		mdProof = []any{a.Device, a.UUID, a.Level, a.Disks, a.Size, a.Degraded}
	}
	meta, e := json.Marshal([]any{v.Stage, v.Created, v.Disks, mdProof, fingerprints})
	if e != nil {
		return Reply{}, e
	}
	p, e := m.removals.authorize(time.Now(), r, v, ds, secure.Digest(string(meta)))
	if e != nil || p != nil {
		return Reply{Plan: p}, e
	}
	if ctx.Err() != nil {
		return Reply{}, ctx.Err()
	}
	op, done := context.WithTimeout(context.Background(), 8*time.Minute)
	defer done()
	if e = checkDir(); e != nil {
		return Reply{}, e
	}
	if !generationUnchanged(ds) {
		return Reply{}, errIdentity
	}
	if v.Name != "" {
		if e = m.registry.Revoke(v.Name); e != nil {
			return Reply{}, e
		}
		v.Stage = "retiring"
		v.Protection = ""
		v.IdentityIssue = ""
		v.PoolState = ""
		if e = secure.Save(m.recordFile(v.Name), v); e != nil {
			return Reply{}, e
		}
	}
	if a != nil {
		if e = exclusiveMD(a); e != nil {
			return Reply{}, e
		}
		if _, e = m.r.run(op, time.Minute, nil, mdadm, "--stop", "/dev/"+a.Device); e != nil {
			return Reply{}, e
		}
	}
	for i, d := range ds {
		if !generationUnchanged(ds) {
			return Reply{}, errIdentity
		}
		if current, e := m.reclaimFingerprint(op, d, false); e != nil || current != fingerprints[i] {
			return Reply{}, errors.Join(errIdentity, e)
		}
		if d.reclaimKind == "zfs" || d.reclaimKind == "missing-label" {
			e = m.clearZFS(op, d)
		} else {
			_, e = m.r.run(op, time.Minute, nil, wipefs, "--lock=yes", "--all", "--types", "ext4,xfs,linux_raid_member,zfs_member", "/dev/"+d.Name)
		}
		if e != nil {
			return Reply{}, fmt.Errorf("清理 %s 未完成，已停止后续磁盘：%w", d.Name, e)
		}
	}
	if e = m.releaseMembers(op, ds); e != nil {
		return Reply{}, e
	}
	if v.Name == "" {
		return Reply{}, nil
	}
	if e = checkDir(); e != nil {
		return Reply{}, e
	}
	if e = os.Remove(dir); e != nil && !os.IsNotExist(e) {
		return Reply{}, e
	}
	return Reply{}, m.archive(v)
}
