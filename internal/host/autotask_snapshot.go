package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/appliance"
)

func (m *Machine) restorePoint() string { return filepath.Join(m.db, "autotask-checkpoint") }

// Check both members and their identities before any copy or exchange.
// The private filesystem is offline and never mounted by the root process.
func checkTaskSlot(dir string) (string, string, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return "", "", err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return "", "", os.ErrPermission
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		return "", "", os.ErrInvalid
	}
	tag := fmt.Sprintf("%d", info.Sys().(*syscall.Stat_t).Ino)
	for _, n := range []string{taskProgram, taskData} {
		f, err := os.Lstat(filepath.Join(dir, n))
		if err != nil || !f.Mode().IsRegular() {
			return "", "", os.ErrPermission
		}
		st := f.Sys().(*syscall.Stat_t)
		if st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || n == taskProgram && f.Mode().Perm() != 0555 || n == taskData && (f.Mode().Perm() != 0600 || f.Size() != addon.Quota) {
			return "", "", os.ErrPermission
		}
		tag += fmt.Sprintf("/%d/%d", st.Ino, f.ModTime().UnixNano())
	}
	version, err := addon.Inspect(filepath.Join(dir, taskProgram))
	if err != nil {
		return "", "", err
	}
	return version.Version, tag, nil
}

func (m *Machine) switchTaskSlot(ctx context.Context, a, b string) error {
	if _, _, e := checkTaskSlot(a); e != nil {
		return e
	}
	if _, _, e := checkTaskSlot(b); e != nil {
		return e
	}
	// Debian 13 coreutils uses renameat2(RENAME_EXCHANGE), with copying
	// explicitly disabled. A filesystem without exchange support fails closed.
	if _, err := m.r.run(ctx, 10*time.Second, nil, "/usr/bin/mv", "--exchange", "--no-copy", "-T", "--", a, b); err != nil {
		return errors.New("无法整组交换组件和私有数据，请检查系统盘文件系统")
	}
	return syncTaskDir(m.db)
}

func (m *Machine) checkpointTask(ctx context.Context) error {
	src, dst := m.taskDir(), m.restorePoint()
	version, identity, err := checkTaskSlot(src)
	if err != nil {
		return err
	}
	space, err := appliance.SystemVolume(m.db)
	if err != nil || space.Available < addon.Quota+addon.MaxBinary {
		return errors.New("创建还原点需再预留约 1 GiB 和系统维护空间")
	}
	tmp, err := os.MkdirTemp(m.db, ".task-checkpoint-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, n := range []string{taskProgram, taskData} {
		dest := filepath.Join(tmp, n)
		if _, err = m.r.run(ctx, 100*time.Second, nil, "/usr/bin/cp", "--reflink=never", "--sparse=always", "--preserve=mode", "--", filepath.Join(src, n), dest); err != nil {
			return errors.New("复制组件还原点失败，请检查空间")
		}
		f, e := os.OpenFile(dest, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return e
		}
		err = f.Sync()
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	if v, _, e := checkTaskSlot(tmp); e != nil || v != version {
		return addon.ErrDigest
	}
	if _, id, e := checkTaskSlot(src); e != nil || id != identity {
		return errTaskChanged
	}
	if err = syncTaskDir(tmp); err != nil {
		return err
	}
	if _, err = os.Lstat(dst); os.IsNotExist(err) {
		if err = os.Rename(tmp, dst); err != nil {
			return err
		}
		return syncTaskDir(m.db)
	}
	if err != nil {
		return err
	}
	return m.switchTaskSlot(ctx, tmp, dst)
}

func (m *Machine) rollbackTask(ctx context.Context) error {
	if _, _, e := checkTaskSlot(m.restorePoint()); e != nil {
		return e
	}
	fd, e := os.OpenFile(filepath.Join(m.restorePoint(), taskData), os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer fd.Close()
	info, e := fd.Stat()
	if e != nil {
		return e
	}
	space, e := appliance.SystemVolume(m.db)
	if e != nil || space.Available < max(0, addon.Quota-info.Sys().(*syscall.Stat_t).Blocks*512) {
		return errors.New("恢复组件的可用空间不足")
	}
	if e = syscall.Fallocate(int(fd.Fd()), 0, 0, addon.Quota); e != nil {
		return e
	}
	if e = fd.Sync(); e != nil {
		return e
	}
	return m.switchTaskSlot(ctx, m.taskDir(), m.restorePoint())
}

func (m *Machine) purgeTask() error {
	for _, dir := range []string{m.restorePoint(), m.taskDir()} {
		if dir == m.restorePoint() {
			if _, _, err := checkTaskSlot(dir); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(dir, taskProgram)); err != nil {
				return err
			}
		}
		// Only remove fixed internal paths, never a directory supplied by a user.
		if e := os.Remove(filepath.Join(dir, taskData)); e != nil && !os.IsNotExist(e) {
			return e
		}
		if e := os.Remove(dir); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return syncTaskDir(m.db)
}
