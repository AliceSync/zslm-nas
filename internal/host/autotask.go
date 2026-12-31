package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const taskProgram = "autotask"
const taskData = "private.ext4"

func (m *Machine) taskDir() string { return filepath.Join(m.db, "autotask") }

var errTaskChanged = errors.New("AutoTask 状态已更新，请刷新后重试")

func (m *Machine) taskStatus(ctx context.Context) (addon.Status, error) {
	dir := m.taskDir()
	var st addon.Status
	if d, err := os.Lstat(dir); err == nil {
		if !d.IsDir() || d.Mode().Perm() != 0700 || int(d.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return st, os.ErrPermission
		}
	} else if !os.IsNotExist(err) {
		return st, err
	}
	bin := filepath.Join(dir, taskProgram)
	fileID, dataID := "", ""
	if f, e := os.Lstat(bin); e == nil {
		st.Installed = true
		fileID = fmt.Sprintf("%x/%d/%d", f.Sys().(*syscall.Stat_t).Ino, f.ModTime().UnixNano(), f.Size())
		if v, err := addon.Inspect(bin); err != nil || f.Mode().Perm() != 0555 || int(f.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			st.Warning = "程序校验未通过，已禁止启动。请重新安装已核对的版本。"
		} else {
			st.Version = v.Version
		}
	} else if !os.IsNotExist(e) {
		return st, e
	}
	if f, e := os.Lstat(filepath.Join(dir, taskData)); e == nil {
		st.Data = true
		dataID = fmt.Sprintf("%x/%x", f.Sys().(*syscall.Stat_t).Dev, f.Sys().(*syscall.Stat_t).Ino)
		if !f.Mode().IsRegular() || f.Size() != addon.Quota || f.Mode().Perm() != 0600 || int(f.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || f.Sys().(*syscall.Stat_t).Nlink != 1 {
			st.StorageError = true
			st.Warning = "专用数据盘大小或权限异常，请恢复备份"
		}
	} else if !os.IsNotExist(e) {
		return st, e
	}
	if st.Installed && !st.Data {
		st.StorageError = true
		st.Warning = "专用数据盘缺失，请恢复备份"
	}
	out, e := m.r.run(ctx, 8*time.Second, nil, systemctl, "show", addon.Unit, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState")
	if e != nil || !strings.Contains(string(out), "LoadState=loaded") {
		return st, errors.New("未检测到 AutoTask 系统服务，请检查作死Nas 安装包")
	}
	var active string
	for line := range strings.Lines(string(out)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ActiveState":
			active = v
			st.Running = v == "active"
		case "UnitFileState":
			st.Enabled = v == "enabled"
		}
	}
	if active == "" {
		return st, errors.New("无法核对 AutoTask 服务状态")
	}
	if active == "failed" && st.Warning == "" {
		st.Warning = "服务启动失败，请查看日志中心的 AutoTask 服务日志"
	}
	st.Token = secure.Digest(fmt.Sprintf("%s/%s/%s/%s/%t/%t/%s", fileID, dataID, st.Version, active, st.Enabled, st.Data, st.Warning))
	return st, nil
}
func (m *Machine) taskUnit(ctx context.Context, op string) error {
	if op != "enable" && op != "disable" && op != "stop" && op != "start" && op != "reset-failed" {
		return os.ErrInvalid
	}
	_, err := m.r.run(ctx, 50*time.Second, nil, systemctl, op, addon.Unit)
	if err != nil {
		return fmt.Errorf("AutoTask 服务操作失败（%s），请查看服务日志", op)
	}
	return nil
}
func (m *Machine) taskStart(ctx context.Context) error {
	// Keep automatic retries bounded. A deliberate repair or manual restart
	// should not inherit a previous startup failure's rate limit.
	_ = m.taskUnit(ctx, "reset-failed") // idle units can be garbage-collected
	if e := m.taskUnit(ctx, "start"); e != nil {
		return e
	}
	// Conditions that are skipped can make "systemctl start" exit zero.
	started, e := m.taskStatus(ctx)
	if e != nil || !started.Running || started.Version == "" || started.StorageError {
		_ = m.taskUnit(ctx, "stop")
		return errors.New("AutoTask 服务未进入就绪状态，请查看服务日志")
	}
	if e := m.taskUnit(ctx, "enable"); e != nil {
		_ = m.taskUnit(ctx, "stop")
		return e
	}
	return nil
}
func (m *Machine) controlAutoTask(ctx context.Context, v Request) (addon.Status, error) {
	if v.Action == "status" {
		// Hash only one on-disk program at a time. A passive desktop
		// check must not veto a reboot while no installation is running.
		m.addonCheckMu.Lock()
		defer m.addonCheckMu.Unlock()
		if ctx.Err() != nil {
			return addon.Status{}, ctx.Err()
		}
		m.addonMu.RLock()
		defer m.addonMu.RUnlock()
		return m.taskStatus(ctx)
	}
	m.addonMu.Lock()
	defer m.addonMu.Unlock()
	st, err := m.taskStatus(ctx)
	if err != nil {
		return st, err
	}
	if !secure.Same(v.Token, st.Token) {
		return st, errTaskChanged
	}
	if !st.Installed && !st.Running && !st.Enabled {
		return st, os.ErrNotExist
	}
	// Once a state change begins, a disconnected browser must not cancel
	// systemctl midway through shutdown, publication or rollback.
	tx, done := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer done()
	switch v.Action {
	case "start":
		if st.Version == "" || !st.Data || st.StorageError {
			return st, addon.ErrDigest
		}
		err = m.taskStart(tx)
	case "stop", "uninstall":
		if err = m.taskUnit(tx, "stop"); err == nil {
			err = m.taskUnit(tx, "disable")
		}
		if err == nil && v.Action == "uninstall" {
			// Keep the private filesystem, including tasks and secrets. Never
			// follow a replaced link or recursively delete an arbitrary tree.
			p := filepath.Join(m.taskDir(), taskProgram)
			if err = os.Remove(p); os.IsNotExist(err) {
				err = nil
			}
			if err == nil {
				err = syncTaskDir(m.taskDir())
			}
		}
	default:
		return st, os.ErrPermission
	}
	if err != nil {
		return st, err
	}
	return m.taskStatus(tx)
}
func syncTaskDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func taskIDs() (string, error) {
	u, err := user.Lookup(addon.Account)
	if err != nil {
		return "", os.ErrPermission
	}
	uid, e := strconv.Atoi(u.Uid)
	gid, g := strconv.Atoi(u.Gid)
	if e != nil || g != nil || uid < 1 || uid >= 1000 || gid < 1 {
		return "", os.ErrPermission
	}
	return fmt.Sprintf("%d:%d", uid, gid), nil
}

// This is a file in the root agent's 0700 directory, never a caller-
// supplied device. The image is mounted only in the unit's own namespace.
func (m *Machine) createTaskDisk(ctx context.Context, owner string) error {
	dir := m.taskDir()
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return err
	}
	if fs.Bavail*uint64(fs.Bsize) < uint64(addon.Quota)+(1<<30) {
		return errors.New("首次安装要求系统盘至少有 2 GiB 可用空间")
	}
	f, err := os.CreateTemp(dir, ".data-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Truncate(addon.Quota); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if _, err = m.r.run(ctx, 40*time.Second, nil, mkfs, "-q", "-F", "-m", "0", "-E", "root_owner="+owner, f.Name()); err != nil {
		return errors.New("无法创建 AutoTask 专用数据盘")
	}
	if err = os.Link(f.Name(), filepath.Join(dir, taskData)); err != nil {
		return err
	}
	if err = os.Remove(f.Name()); err != nil {
		return err
	}
	return syncTaskDir(dir)
}

// The root process receives only the bounded standard executable. It
// independently checks the pinned digest; it never parses a network archive.
func (m *Machine) InstallAutoTask(ctx context.Context, version, token string, src io.Reader) (addon.Status, error) {
	var empty addon.Status
	v, err := addon.Select(version)
	if err != nil {
		return empty, err
	}
	if !secure.Hex(token, 32) {
		return empty, errTaskChanged
	}
	if !m.addonMu.TryLock() {
		return empty, errors.New("AutoTask 正在操作中，请稍后重试")
	}
	defer m.addonMu.Unlock()
	before, err := m.taskStatus(ctx)
	if err != nil {
		return empty, err
	}
	if !secure.Same(before.Token, token) {
		return empty, errTaskChanged
	}
	if before.StorageError {
		return empty, errors.New(before.Warning)
	}
	if before.Installed && before.Version != "" && before.Version != version {
		return empty, errors.New("请备份任务并先卸载当前版本")
	}
	payload, err := io.ReadAll(io.LimitReader(src, v.BinaryBytes+1))
	if err != nil {
		return empty, addon.ErrDigest
	}
	if got, e := addon.Identify(payload); e != nil || got != v {
		return empty, addon.ErrDigest
	}
	owner, err := taskIDs()
	if err != nil {
		return empty, err
	}
	dir := m.taskDir()
	if err = os.MkdirAll(dir, 0700); err != nil {
		return empty, err
	}
	if !before.Data {
		if err = m.createTaskDisk(ctx, owner); err != nil {
			return empty, err
		}
	}
	tmp, err := os.CreateTemp(dir, ".verified-")
	if err != nil {
		return empty, err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(payload); err == nil {
		err = tmp.Chmod(0555)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return empty, err
	}
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	tx, done := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer done()
	target := filepath.Join(dir, taskProgram)
	backup := tmp.Name() + ".prior"
	if before.Installed {
		if err = os.Link(target, backup); err != nil {
			return empty, err
		}
		defer os.Remove(backup)
	}
	if before.Installed || before.Running || before.Enabled {
		if err = m.taskUnit(tx, "stop"); err != nil {
			return empty, err
		}
	}
	published := false
	if err = os.Rename(tmp.Name(), target); err == nil {
		published = true
		err = syncTaskDir(dir)
	}
	if err == nil {
		err = m.taskStart(tx)
	}
	if err != nil {
		failed := m.taskUnit(tx, "stop") != nil
		if published {
			if before.Installed {
				if os.Rename(backup, target) != nil {
					failed = true
				}
			} else if os.Remove(target) != nil {
				failed = true
			}
			if syncTaskDir(dir) != nil {
				failed = true
			}
		}
		if before.Enabled {
			if m.taskUnit(tx, "enable") != nil {
				failed = true
			}
		} else if m.taskUnit(tx, "disable") != nil {
			failed = true
		}
		if before.Running && before.Version != "" && m.taskUnit(tx, "start") != nil {
			failed = true
		}
		if failed {
			return empty, errors.New("安装未完成，恢复原服务状态失败，请检查 AutoTask 服务日志，专用数据盘已保留")
		}
		return empty, err
	}
	return m.taskStatus(tx)
}
