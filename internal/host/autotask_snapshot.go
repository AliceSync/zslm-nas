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
func (m *Machine) checkTaskSlot(dir string) (string, string, error) {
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
		path := filepath.Join(dir, n)
		if n == taskData {
			image, _, e := m.taskImage(dir)
			if e != nil {
				return "", "", e
			}
			path = image
		}
		f, err := os.Lstat(path)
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
	if _, _, e := m.checkTaskSlot(a); e != nil {
		return e
	}
	if _, _, e := m.checkTaskSlot(b); e != nil {
		return e
	}
	// Debian 13 coreutils uses renameat2(RENAME_EXCHANGE), with copying
	// explicitly disabled. A filesystem without exchange support fails closed.
	if _, err := m.r.run(ctx, 10*time.Second, nil, "/usr/bin/mv", "--exchange", "--no-copy", "-T", "--", a, b); err != nil {
		return errors.New("无法整组交换组件和私有数据，请检查系统盘文件系统")
	}
	return syncTaskDir(m.db)
}

func taskSpace(system, dir string, required int64) error {
	space, e := appliance.SystemVolume(system)
	if e != nil {
		return e
	}
	// The program uses the system reserve check. Its private disk must be on a different filesystem.
	var root, data syscall.Stat_t
	if syscall.Stat(system, &root) != nil || syscall.Stat(dir, &data) != nil {
		return errAppLocation
	}
	needed := int64(addon.MaxBinary + 4<<20)
	if root.Dev == data.Dev {
		return errAppLocation
	} else {
		var fs syscall.Statfs_t
		if syscall.Statfs(dir, &fs) != nil || fs.Bavail*uint64(fs.Bsize) < uint64(required+64<<20) {
			return errors.New("数据池可用空间不足，请为每个组件数据盘及还原点各预留 1 GiB")
		}
	}
	if space.Available < needed {
		return errors.New("系统盘空间不足，须为程序和系统维护保留空间")
	}
	return nil
}

func (m *Machine) checkpointTask(ctx context.Context) error {
	src, dst := m.taskDir(), m.restorePoint()
	version, identity, err := m.checkTaskSlot(src)
	if err != nil {
		return err
	}
	image, disk, err := m.taskImage(src)
	if err != nil {
		return err
	}
	if err = taskSpace(m.db, filepath.Dir(image), addon.Quota); err != nil {
		return err
	}
	if prev, err := readTaskDisk(dst); err != nil {
		return err
	} else if prev.Pool != "" && prev.Location != disk.Location {
		return errTaskChanged
	}
	tmp, err := os.MkdirTemp(m.db, ".task-checkpoint-")
	if err != nil {
		return err
	}
	// After an exchange tmp names the retired checkpoint. Resolve the
	// current reference before cleaning up, never reuse the new disk name.
	defer func() {
		if _, e := os.Lstat(tmp); e == nil {
			if e = m.deleteTaskDisk(tmp); e == nil {
				_ = os.RemoveAll(tmp)
			}
		}
	}()
	target, next, e := m.allocateTaskPath(disk.Location)
	if e != nil {
		return e
	}
	registered := false
	defer func() {
		if !registered {
			_ = os.Remove(target)
		}
	}()
	for _, n := range []string{taskProgram, taskData} {
		source, dest := filepath.Join(src, n), filepath.Join(tmp, n)
		if n == taskData {
			source, dest = image, target
		}
		if _, err = m.r.run(ctx, 100*time.Second, nil, "/usr/bin/cp", "--reflink=never", "--sparse=always", "--preserve=mode", "--", source, dest); err != nil {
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
	if err = recordTaskDisk(tmp, target, next); err != nil {
		return err
	}
	registered = true
	if v, _, e := m.checkTaskSlot(tmp); e != nil || v != version {
		return addon.ErrDigest
	}
	if _, id, e := m.checkTaskSlot(src); e != nil || id != identity {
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
	if _, _, e := m.checkTaskSlot(m.restorePoint()); e != nil {
		return e
	}
	image, disk, e := m.taskImage(m.restorePoint())
	if e != nil {
		return e
	}
	_, current, e := m.taskImage(m.taskDir())
	if e != nil || current.Location != disk.Location || disk.Pool != "" && current.Key == disk.Key {
		return errTaskChanged
	}
	fd, e := os.OpenFile(image, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer fd.Close()
	info, e := fd.Stat()
	if e != nil {
		return e
	}
	if e = taskSpace(m.db, filepath.Dir(image), max(0, addon.Quota-info.Sys().(*syscall.Stat_t).Blocks*512)); e != nil {
		return e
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
			if _, _, err := m.checkTaskSlot(dir); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(dir, taskProgram)); err != nil {
				return err
			}
		}
		// Only remove fixed internal paths, never a directory supplied by a user.
		if e := m.deleteTaskDisk(dir); e != nil {
			return e
		}
		if e := os.Remove(dir); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return syncTaskDir(m.db)
}
