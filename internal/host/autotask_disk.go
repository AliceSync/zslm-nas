package host

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

// Each system slot contains only the executable and a root-written pin.
// Exchanging slots switches each program and its data as a matching pair.
const taskReference = "disk.json"

type taskDisk struct {
	shop.Location
	Key   string `json:"key"`
	Inode uint64 `json:"inode"`
}

func readTaskDisk(dir string) (taskDisk, error) {
	var d taskDisk
	if _, e := os.Lstat(filepath.Join(dir, taskData)); !os.IsNotExist(e) {
		return d, errAppSettings
	}
	ref := filepath.Join(dir, taskReference)
	st, e := os.Lstat(ref)
	if os.IsNotExist(e) {
		return d, nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Nlink != 1 || secure.LoadBounded(ref, &d, 4096) != nil || !d.Valid() || d.Inode == 0 || !secure.Hex(d.Key, 16) {
		return taskDisk{}, errAppSettings
	}
	return d, nil
}

func (m *Machine) diskPath(d taskDisk, create bool) (string, error) {
	if !d.Valid() || !secure.Hex(d.Key, 16) {
		return "", errAppSettings
	}
	root, e := m.appRoot(d.Location)
	if e != nil {
		return "", e
	}
	folder, e := systemDir(root, create, "addons", "autotask")
	if e != nil {
		return "", e
	}
	return filepath.Join(folder, d.Key+".ext4"), nil
}
func (m *Machine) taskImage(dir string) (string, taskDisk, error) {
	d, e := readTaskDisk(dir)
	if e != nil {
		return "", d, e
	}
	if d == (taskDisk{}) {
		return "", d, nil
	}
	path, e := m.diskPath(d, false)
	if e != nil {
		return "", d, e
	}
	f, e := os.Lstat(path)
	if e != nil || !validTaskImage(f) || f.Sys().(*syscall.Stat_t).Ino != d.Inode {
		return "", d, errAppLocation
	}
	return path, d, nil
}
func (m *Machine) allocateTaskPath(loc shop.Location) (string, taskDisk, error) {
	d := taskDisk{Location: loc, Key: secure.Random(16)}
	path, e := m.diskPath(d, true)
	if e == nil {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return "", d, errTaskChanged
		}
	}
	return path, d, e
}
func recordTaskDisk(dir, path string, d taskDisk) error {
	if e := syncTaskDir(filepath.Dir(path)); e != nil {
		return e
	}
	info, e := os.Lstat(path)
	if e != nil || !d.Valid() || !secure.Hex(d.Key, 16) || !validTaskImage(info) {
		return errAppSettings
	}
	d.Inode = info.Sys().(*syscall.Stat_t).Ino
	b, e := json.Marshal(d)
	if e != nil {
		return e
	}
	return secure.CreateOnce(filepath.Join(dir, taskReference), b)
}
func (m *Machine) deleteTaskDisk(dir string) error {
	disk, d, e := m.taskImage(dir)
	if e != nil {
		return e
	}
	if d.Pool == "" {
		return nil
	}
	if e = os.Remove(disk); e != nil && !os.IsNotExist(e) {
		return e
	}
	if e = syncTaskDir(filepath.Dir(disk)); e != nil {
		return e
	}
	return os.Remove(filepath.Join(dir, taskReference))
}
func validTaskImage(f os.FileInfo) bool {
	if f == nil || !f.Mode().IsRegular() || f.Size() != addon.Quota || f.Mode().Perm() != 0600 {
		return false
	}
	s := f.Sys().(*syscall.Stat_t)
	return s.Uid == uint32(os.Geteuid()) && s.Nlink == 1
}
func (m *Machine) taskRuntimeImage() string {
	runtime := string(m.registry)
	if runtime == "" {
		runtime = m.db
	}
	return filepath.Join(runtime, "autotask.ext4")
}

// The unit only sees an image approved in this boot. Never let a failed
// pool check fall through to a newly allocated system-disk image.
func (m *Machine) publishTaskDisk() error {
	image, _, e := m.taskImage(m.taskDir())
	if e != nil {
		return e
	}
	st, e := os.Lstat(image)
	if e != nil || !validTaskImage(st) {
		return errors.New("AutoTask 数据盘未通过身份或权限检查")
	}
	target := m.taskRuntimeImage()
	tmp := target + "." + secure.Random(8)
	if e = os.Symlink(image, tmp); e != nil {
		return e
	}
	defer os.Remove(tmp)
	return os.Rename(tmp, target)
}
func (m *Machine) restoreTask(ctx context.Context) {
	m.appDataMu.RLock()
	defer m.appDataMu.RUnlock()
	m.addonMu.Lock()
	defer m.addonMu.Unlock()
	if _, e := os.Lstat(filepath.Join(m.taskDir(), taskProgram)); e != nil {
		return
	}
	st, e := m.taskStatus(ctx)
	if e != nil || st.StorageError || st.Version == "" {
		log.Printf("AutoTask 状态或私有数据盘不可用，已跳过自启")
		return
	}
	if st.Running {
		if e = m.publishTaskDisk(); e != nil {
			log.Printf("刷新 AutoTask 数据盘失败: %v", e)
		}
	} else if st.Enabled {
		if e = m.taskStart(ctx); e != nil {
			log.Printf("AutoTask 自启失败: %v", e)
		}
	}
}

func (m *Machine) stopTaskOnPool(ctx context.Context, pool string) {
	if m.db == "" {
		return
	}
	d, e := readTaskDisk(m.taskDir())
	if e == nil && d.Pool != pool {
		return
	}
	m.addonMu.Lock()
	defer m.addonMu.Unlock()
	_ = os.Remove(m.taskRuntimeImage())
	tx, cancel := context.WithTimeout(ctx, 24*time.Second)
	defer cancel()
	if err := m.taskUnit(tx, "stop"); err != nil {
		log.Printf("保护存储池时 AutoTask 未确认停止: %v", err)
	}
}
