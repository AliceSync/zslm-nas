package host

import (
	"context"
	"errors"
	"log"
	"time"
)

const mkfsXFS = "/usr/sbin/mkfs.xfs"
const repairXFS = "/usr/sbin/xfs_repair"

func blockFormat(fs string) bool { return fs == "ext4" || fs == "xfs" }
func poolFormat(level, fs string) string {
	if isZFS(level) || level == "zfs-auto" {
		if fs == "" || fs == "zfs" {
			return "zfs"
		}
		return ""
	}
	if fs == "" {
		return "ext4"
	}
	if blockFormat(fs) {
		return fs
	}
	return ""
}
func (v Volume) format() string { return poolFormat(v.Level, v.Filesystem) }
func validFormat(level, fs, name string) error {
	f := poolFormat(level, fs)
	if f == "" {
		return errors.New("布局与文件系统不匹配。MD 或单盘可选 ext4、XFS，ZFS 自带文件系统")
	}
	if f == "xfs" && len(name) > 12 {
		return errors.New("XFS 内部标识最长 12 位。可留空自动生成，显示名称不限于英文")
	}
	return nil
}

func formatCommand(v Volume) (string, []string, error) {
	if !importName(v.Name) || validFormat(v.Level, v.Filesystem, v.Name) != nil {
		return "", nil, errPlan
	}
	switch v.format() {
	case "ext4":
		args := []string{"-q", "-E", "nodiscard", "-m", "1", "-L", v.Name}
		// One -F permits a whole disk. Never override busy-device detection.
		if v.Level == "single" {
			args = append(args, "-F")
		}
		return mkfs, args, nil
	case "xfs":
		// Keep the default signature and mounted-device checks. A previous
		// signature on a reused MD is handled separately, before this point.
		return mkfsXFS, []string{"-q", "-K", "-L", v.Name}, nil
	}
	return "", nil, errPlan
}

var errFSPending = errors.New("设备列表尚未报告文件系统类型，未挂载。请核对磁盘和文件系统后重试挂载，不要再次格式化")

// lsblk can observe the udev database before a completed mkfs is visible.
// Only wait for a missing type on a newly formatted, unmounted single disk.
// probe must recheck identity, kernel generation, mounts and holders on every
// call. No mount or filesystem mutation occurs here. attachBlock probes the
// superblock again before the single mount attempt.
func (m *Machine) singleMountSource(ctx context.Context, v Volume, probe func(context.Context) (Disk, error)) (Disk, error) {
	d, err := probe(ctx)
	if err != nil {
		return Disk{}, err
	}
	if d.FSType == v.format() {
		return d, nil
	}
	if d.FSType != "" {
		return Disk{}, errFSID
	}
	if v.Stage != "formatted" || len(d.Mounts) != 0 {
		return Disk{}, errFSPending
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	id, err := m.filesystemID(ctx, "/dev/"+d.Name, v.format())
	if err != nil {
		return Disk{}, err
	}
	if id != v.FSID {
		return Disk{}, errFSID
	}
	log.Printf("存储池 %s 格式化后已核对 UUID，等待设备列表刷新", v.Name)
	if _, e := m.r.run(ctx, 4*time.Second, nil, "/usr/bin/udevadm", "settle", "--timeout=3"); e != nil && ctx.Err() == nil {
		log.Printf("存储池 %s 等待设备事件未完成，重新读取设备信息：%v", v.Name, e)
	}
	for _, wait := range []time.Duration{0, 150 * time.Millisecond, 500 * time.Millisecond} {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return Disk{}, ctx.Err()
			case <-time.After(wait):
			}
		}
		if err := ctx.Err(); err != nil {
			return Disk{}, err
		}
		next, err := probe(ctx)
		if err != nil {
			return Disk{}, err
		}
		if driveTicket(next) != driveTicket(d) || next.DataPartition != d.DataPartition || len(next.Mounts) != 0 {
			return Disk{}, errIdentity
		}
		if next.FSType == v.format() {
			return next, nil
		}
		if next.FSType != "" {
			return Disk{}, errFSID
		}
	}
	return Disk{}, errFSPending
}
