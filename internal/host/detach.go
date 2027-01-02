package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// A second bind, or a submount such as a running container's data disk,
// must not outlive publication of the pool. The kernel performs the final
// atomic busy check. Do not use lazy detach, MNT_FORCE or recursive unmount.
func exclusiveMount(raw, dir string) bool {
	dev, ok := parseMounts(raw, dir)
	if !ok || !deviceNumber.MatchString(dev) {
		return false
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 10 || f[2] == dev && f[4] != dir || strings.HasPrefix(f[4], dir+"/") {
			return false
		}
	}
	return true
}

// A pool under write protection may still have a kernel mount. Its original
// filesystem can be detached even if the MD array lost one of its members.
// This exception only removes access, it never authorizes writes or imports.
func (m *Machine) detachSource(ctx context.Context, v Volume, dir string) ([]Disk, string, error) {
	if v.Stage != "ready" && v.Stage != "offline" {
		return nil, "", errPlan
	}
	if err := exportDependency(v.Name); err != nil {
		return nil, "", err
	}
	raw, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil || !exclusiveMount(string(raw), dir) {
		return nil, "", errors.New("挂载点不存在、有子挂载或另有绑定，请关闭使用它的服务并核实挂载")
	}
	inv, e := readDisks(ctx, m.r)
	if e != nil {
		return nil, "", e
	}
	ds, report := resolveMembers(v.Disks, inv)
	var disks []Disk
	for i, r := range report {
		if r.State == "missing" && isMD(v.Level) {
			continue
		}
		if r.State != "matched" {
			return nil, "", errIdentity
		}
		for _, p := range ds[i].Mounts {
			if p != dir {
				return nil, "", errIdentity
			}
		}
		disks = append(disks, ds[i])
	}
	if len(disks) == 0 || !generationUnchanged(disks) {
		return nil, "", errIdentity
	}
	kind, src := v.format(), ""
	switch {
	case v.Level == "single" && len(disks) == 1:
		src = "/dev/" + disks[0].Name
		if !empty("/sys/class/block/" + disks[0].Name + "/holders") {
			return nil, "", errIdentity
		}
	case isZFS(v.Level):
		kind, src = "zfs", poolName(v.Name)
		if err := m.zfsIdle(ctx, v, disks, true); err != nil {
			return nil, "", err
		}
	case isMD(v.Level):
		a, err := findArray(v, readArrays())
		if err != nil || !mdName.MatchString(a.Device) || a.Level != "raid"+v.Level || a.Sync != "idle" || !empty("/sys/class/block/"+a.Device+"/holders") || len(a.Disks) == 0 {
			return nil, "", errors.New("阵列身份异常、正在同步或被占用，请先核对阵列状态")
		}
		for _, member := range a.Disks {
			if !slices.ContainsFunc(disks, func(d Disk) bool { return d.Name == member }) {
				return nil, "", errIdentity
			}
		}
		src = "/dev/" + a.Device
	default:
		return nil, "", errPlan
	}
	if blockFormat(kind) {
		id, e := m.filesystemID(ctx, src, kind)
		if e != nil || id != v.FSID {
			return nil, "", errFSID
		}
	}
	if !sourceIn(string(raw), dir, kind, src, true) && !sourceIn(string(raw), dir, kind, src, false) {
		return nil, "", errIdentity
	}
	return disks, src, nil
}

func (m *Machine) detach(ctx context.Context, r Request) (Reply, error) {
	name := r.Name
	if !volumeName.MatchString(name) || name == "local" {
		return Reply{}, errPlan
	}
	vs, e := m.savedVolumes()
	if e != nil {
		return Reply{}, e
	}
	for _, v := range vs {
		if v.Name != name {
			continue
		}
		if v.Replacement != nil {
			return Reply{}, errRebuilding
		}
		if v.Name != "" {
			if err := m.fsAllowed(ctx, v, false); err != nil {
				return Reply{}, err
			}
		}
		dir := filepath.Join(m.volumes, name)
		disks, src, err := m.detachSource(ctx, v, dir)
		if err != nil {
			return Reply{}, err
		}
		tag := secure.Digest(src + "|" + checkTag(v, disks))
		if r.Op == "unmount-check" {
			return Reply{Text: tag}, nil
		}
		if r.Token != "" && !secure.Same(tag, r.Token) {
			return Reply{}, errPlan
		}
		if ctx.Err() != nil {
			return Reply{}, ctx.Err()
		}
		op, done := context.WithTimeout(context.Background(), 3*time.Minute)
		defer done()
		if !generationUnchanged(disks) {
			return Reply{}, errIdentity
		}
		if err = m.registry.Revoke(name); err != nil {
			return Reply{}, err
		}
		original := v
		restore := func() error {
			if err := secure.Save(m.recordFile(name), original); err != nil {
				return err
			}
			if original.Stage == "ready" && m.protected(name) == "" {
				return m.attach(op, original)
			}
			return nil
		}
		v.Mounted, v.Active, v.Stage = false, false, "offline"
		if err = secure.Save(m.recordFile(name), v); err != nil {
			return Reply{}, errors.Join(err, restore())
		}
		// Recheck after revocation so a late bind or hardware change cannot turn
		// an authorized request into an operation against a different mount.
		current, source, e := m.detachSource(op, v, dir)
		if e != nil || secure.Digest(source+"|"+checkTag(v, current)) != tag {
			return Reply{}, errors.Join(errIdentity, e, restore())
		}
		if _, err = m.r.run(op, time.Minute, nil, umount, "-i", dir); err != nil {
			if e = restore(); e != nil {
				return Reply{}, fmt.Errorf("卸载未完成，请重新核验挂载：%w", e)
			}
			return Reply{}, errors.New("内核仍报告存储池正在使用，请关闭打开的文件、终端工作目录、共享和虚拟机。未强行分离")
		}
		if _, ok := mountInfo(dir); ok || !generationUnchanged(disks) {
			return Reply{}, errIdentity
		}
		if isZFS(v.Level) {
			if err = m.zfsIdle(op, v, disks, true); err != nil {
				return Reply{}, err
			}
			if _, err = m.r.run(op, time.Minute, nil, zpool, "export", poolName(name)); err != nil {
				return Reply{}, fmt.Errorf("已卸载，ZFS 导出未完成：%w", err)
			}
			m.poolStates.Delete(name)
		}
		return Reply{}, nil
	}
	return Reply{}, errPlan
}
