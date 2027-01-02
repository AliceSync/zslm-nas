package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func isZFS(level string) bool {
	switch level {
	case "zfs", "zfs-mirror", "zfs-raidz1", "zfs-raidz2", "zfs-raidz3", "zfs-stripe":
		return true
	}
	return false
}
func (f *Features) detectZFS() {
	_, e := os.Stat("/sys/module/zfs")
	f.ZFSModule = e == nil
	f.ZFSTools = available(zpool) && available(zfs) && available("/usr/sbin/mount.zfs")
	f.ZFSBlocked = appliance.Enabled() && !appliance.New().ZFSRestricted()
	f.ZFS = f.ZFSModule && f.ZFSTools && !f.ZFSBlocked
}
func zfsAvailable() bool {
	var f Features
	f.detectZFS()
	return f.ZFS
}
func isMD(level string) bool { return slices.Contains([]string{"0", "1", "4", "5", "6", "10"}, level) }
func backendAvailable(level string, f Features) error {
	if isZFS(level) {
		if f.ZFSBlocked {
			return errors.New("ZFS 自动导入保护配置异常，请检查 systemd 配置")
		}
		if !f.ZFS {
			return errors.New("OpenZFS 工具或内核模块未就绪，请先在存储管理中安装并核对模块")
		}
		return nil
	}
	if level == "single" && f.Single {
		return nil
	}
	if isMD(level) && f.RAID {
		return nil
	}
	return errors.New("存储类型无效或缺少 mdadm、e2fsprogs 或 util-linux")
}

func (m *Machine) resolve(ctx context.Context, v Volume) ([]Disk, error) {
	disks, err := readDisks(ctx, m.r)
	if err != nil {
		return nil, err
	}
	members, report := resolveMembers(v.Disks, disks)
	if len(members) < 1 || len(members) > 16 {
		return nil, errIdentity
	}
	for _, r := range report {
		if r.State != "matched" {
			return nil, errIdentity
		}
	}
	if !generationUnchanged(members) {
		return nil, errIdentity
	}
	return members, nil
}

func poolName(n string) string { return "zslm_" + n }
func guid(id string) bool {
	v, err := strconv.ParseUint(id, 10, 64)
	return err == nil && v > 0 && strconv.FormatUint(v, 10) == id
}
func zfsArgs(v Volume) ([]string, error) {
	if !volumeName.MatchString(v.Name) || v.Name == "local" || !isZFS(v.Level) {
		return nil, errPlan
	}
	req := Request{Level: v.Level, Name: v.Name}
	for _, d := range v.Disks {
		req.Disks = append(req.Disks, d.Name)
	}
	disks, _, err := selectDisks(req, v.Disks)
	if err != nil {
		return nil, err
	}
	// Whole disks, no forced import and no auto-mount properties. The agent
	// checks both GUIDs and the complete vdev set before publishing access.
	args := []string{"create", "-o", "cachefile=none", "-o", "ashift=12", "-O", "mountpoint=legacy", "-O", "atime=off", "-O", "compression=lz4", "-O", "devices=off", "-O", "exec=off", "-O", "setuid=off", poolName(v.Name)}
	if v.Level != "zfs" && v.Level != "zfs-stripe" {
		args = append(args, strings.TrimPrefix(v.Level, "zfs-"))
	}
	for _, d := range disks {
		args = append(args, "/dev/"+d.Name)
	}
	return args, nil
}
func (m *Machine) readGUID(ctx context.Context, cmd, name string) (string, error) {
	raw, e := m.r.run(ctx, 12*time.Second, nil, cmd, "get", "-H", "-p", "-o", "value", "guid", name)
	if e != nil {
		return "", e
	}
	val := strings.TrimSpace(string(raw))
	if !guid(val) {
		return "", errIdentity
	}
	return val, nil
}
func (m *Machine) createZFS(ctx context.Context, v Volume) error {
	args, err := zfsArgs(v)
	if err != nil {
		return err
	}
	if !generationUnchanged(v.Disks) {
		return errPlan
	}
	if _, err = m.r.run(ctx, 5*time.Minute, nil, zpool, args...); err != nil {
		return fmt.Errorf("ZFS 创建未完成，保留恢复记录：%w", err)
	}
	name := poolName(v.Name)
	v.UUID, err = m.readGUID(ctx, zpool, name)
	if err != nil {
		return err
	}
	v.FSID, err = m.readGUID(ctx, zfs, name)
	if err != nil {
		return err
	}
	v.Stage = "formatted"
	if err = secure.Save(m.recordFile(v.Name), v); err != nil {
		return err
	}
	return m.attach(ctx, v)
}
func zfsPartition(d string) string {
	if strings.HasPrefix(d, "nvme") {
		return d + "p1"
	}
	return d + "1"
}

// zpool status -LP prints resolved paths. Unknown topologies, log/cache
// devices, spares, duplicate leaves and any unavailable vdev fail closed.
func zfsStatus(raw string, v Volume, members []Disk) (string, bool) {
	n := poolName(v.Name)
	found, config, state, root, group := false, false, "", false, false
	seen := map[string]bool{}
	complete := false
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 1 {
			continue
		}
		switch f[0] {
		case "pool:":
			if len(f) != 2 || f[1] != n || found {
				return "UNKNOWN", false
			}
			found = true
			continue
		case "state:":
			if len(f) != 2 || state != "" {
				return "UNKNOWN", false
			}
			state = f[1]
			continue
		case "scan:":
			if config || !found || state == "" {
				return "UNKNOWN", false
			}
			// An ONLINE pool can still be rebuilding redundancy. A
			// completed "resilvered ... " is historical. A routine scrub
			// does not stop I/O, but removal still requires an idle pool.
			if len(f) >= 2 && f[1] == "resilver" {
				return "RESILVERING", false
			}
			continue
		case "config:":
			if config || complete || !found || state == "" {
				return "UNKNOWN", false
			}
			config = true
			continue
		case "errors:":
			if !config || complete || strings.Join(f, " ") != "errors: No known data errors" {
				return state, false
			}
			complete = true
			config = false
			continue
		}
		if !config || f[0] == "NAME" {
			continue
		}
		if slices.Contains(f, "(resilvering)") {
			return "RESILVERING", false
		}
		if len(f) < 5 || f[1] != "ONLINE" || f[2] != "0" || f[3] != "0" || f[4] != "0" {
			return state, false
		}
		if f[0] == n {
			if root || group || len(seen) != 0 {
				return state, false
			}
			root = true
			continue
		}
		if !root {
			return state, false
		}
		if v.Level != "zfs" && v.Level != "zfs-stripe" && !group {
			if f[0] != strings.TrimPrefix(v.Level, "zfs-")+"-0" {
				return state, false
			}
			group = true
			continue
		}
		matched := ""
		for _, d := range members {
			if f[0] == "/dev/"+d.Name || f[0] == "/dev/"+zfsPartition(d.Name) {
				matched = d.Name
				break
			}
		}
		if matched == "" || seen[matched] {
			return state, false
		}
		seen[matched] = true
	}
	return state, complete && found && root && state == "ONLINE" && len(members) > 0 && len(seen) == len(members) && dataDisks(v.Level, len(members)) > 0 && (group || v.Level == "zfs" || v.Level == "zfs-stripe")
}
func (m *Machine) zfsCheck(ctx context.Context, v Volume, disks []Disk) (string, error) {
	n := poolName(v.Name)
	if !guid(v.UUID) || !guid(v.FSID) {
		return "", errIdentity
	}
	pool, e := m.readGUID(ctx, zpool, n)
	if e != nil || pool != v.UUID {
		return "UNAVAILABLE", errIdentity
	}
	fs, e := m.readGUID(ctx, zfs, n)
	if e != nil || fs != v.FSID {
		return "UNAVAILABLE", errFSID
	}
	raw, e := m.r.run(ctx, 15*time.Second, nil, zpool, "status", "-LP", n)
	if e != nil {
		return "UNKNOWN", e
	}
	state, ok := zfsStatus(string(raw), v, disks)
	m.scans.Store(v.UUID, scanSummary(string(raw)))
	if !ok {
		return state, errors.New("ZFS 存储池降级或成员不匹配，拒绝写入")
	}
	return state, m.safeDataset(ctx, n)
}
func (m *Machine) safeDataset(ctx context.Context, n string) error {
	props, e := m.r.run(ctx, 15*time.Second, nil, zfs, "get", "-H", "-o", "property,value", "mountpoint,exec,setuid,devices", n)
	if e != nil {
		return e
	}
	remaining := map[string]string{"mountpoint": "legacy", "exec": "off", "setuid": "off", "devices": "off"}
	for _, line := range strings.Split(strings.TrimSpace(string(props)), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || remaining[f[0]] != f[1] {
			return errIdentity
		}
		delete(remaining, f[0])
	}
	if len(remaining) > 0 {
		return errIdentity
	}
	return nil
}
func (m *Machine) attachZFS(ctx context.Context, v Volume) error {
	if !zfsAvailable() || !guid(v.UUID) || !guid(v.FSID) {
		return errors.New("ZFS 未就绪或缺少存储池与数据集标识")
	}
	disks, err := m.resolve(ctx, v)
	if err != nil {
		return err
	}
	n := poolName(v.Name)
	if _, e := m.readGUID(ctx, zpool, n); e != nil {
		args := []string{"import", "-N", "-o", "cachefile=none"}
		for _, d := range disks {
			if len(d.Mounts) != 0 {
				return errIdentity
			}
			args = append(args, "-d", "/dev/"+zfsPartition(d.Name))
		}
		if !generationUnchanged(disks) {
			return errIdentity
		}
		if _, err = m.r.run(ctx, time.Minute, nil, zpool, append(args, v.UUID)...); err != nil {
			return fmt.Errorf("无法安全导入 ZFS 池：%w", err)
		}
	}
	state, err := m.zfsCheck(ctx, v, disks)
	m.poolStates.Store(v.Name, state)
	if err != nil {
		return err
	}
	dir := filepath.Join(m.volumes, v.Name)
	if err = os.Mkdir(dir, 0755); err != nil && !os.IsExist(err) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errIdentity
	}
	if _, mounted := mountInfo(dir); !mounted {
		if !empty(dir) || !generationUnchanged(disks) {
			return errPlan
		}
		if _, err = m.r.run(ctx, time.Minute, nil, mount, "-t", "zfs", "-o", "rw,nodev,nosuid,noexec", n, dir); err != nil {
			return err
		}
	}
	if !mountSource(dir, "zfs", n, false) || !generationUnchanged(disks) {
		return errIdentity
	}
	return m.publish(ctx, v, dir)
}

func mountSource(dir, kind, source string, readOnly bool) bool {
	raw, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return false
	}
	return sourceIn(string(raw), dir, kind, source, readOnly)
}
func sourceIn(data, dir, kind, source string, readOnly bool) bool {
	found := false
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != dir {
			continue
		}
		idx := slices.Index(f, "-")
		if found || idx < 6 || len(f) < idx+4 || f[3] != "/" || f[idx+1] != kind || f[idx+2] != source {
			return false
		}
		flags := strings.Split(f[5], ",")
		mode := "rw"
		if readOnly {
			mode = "ro"
		}
		for _, flag := range []string{"nodev", "nosuid", "noexec", mode} {
			if !slices.Contains(flags, flag) {
				return false
			}
		}
		found = true
	}
	return found
}
