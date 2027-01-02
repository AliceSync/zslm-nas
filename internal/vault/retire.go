package vault

import (
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// Active grants have already been checked by Referenced. Drop dormant
// directory references as well, so enabling an old application cannot grant
// it access to a replacement pool.
func forgetPool(d *model.State, name string) {
	delete(d.PoolUsers, name)
	delete(d.PoolIDs, name)
	for key, plan := range d.Tools {
		if plan.Storage.Pool == name {
			delete(d.Tools, key)
		}
	}
	for _, u := range d.Users {
		delete(u.PoolQuotas, name)
	}
	if d.HomePool == name {
		d.HomePool = ""
	}
	for id, g := range d.Instances {
		g.Directories = slices.DeleteFunc(g.Directories, func(v model.Directory) bool { return model.Under("/"+name, v.Path) })
		d.Instances[id] = g
	}
}

// Keep the policy snapshot and the namespace stable through the host's
// final identity check. Open descriptors still prevent an ordinary unmount.
func (fs *FS) RemoveVolume(name string, fn func() error) error {
	return fs.ChangeVolume(name, true, fn)
}

// CheckVolume serializes a host-side inspection with topology changes but
// must not invalidate active reads, copies or scans when a dialog is opened.
func (fs *FS) CheckVolume(name string, destroying bool, fn func() error) error {
	return fs.volumeAction(name, destroying, false, fn)
}

// An offline volume keeps its policies. A destructive operation must not
// leave grants that would be inherited by a new volume of the same name.
func (fs *FS) ChangeVolume(name string, destroying bool, fn func() error) error {
	return fs.volumeAction(name, destroying, true, fn)
}

func (fs *FS) volumeAction(name string, destroying, change bool, fn func() error) error {
	if name == "local" || !model.Name(name) {
		return os.ErrPermission
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	path := "/" + name
	snapshot := fs.store.Snapshot()
	if snapshot.ShareUnder(path) {
		return errors.New("请先撤销此池的网络目录共享")
	}
	for watch := range fs.watches {
		if watch.scanner != "" && slices.ContainsFunc(strings.Split(watch.source, "\n"), func(root string) bool { return model.Under(path, root) }) {
			return errors.New("存储工具正在扫描此池，请先停止任务")
		}
	}
	if destroying && snapshot.Referenced(path) {
		return ErrPolicy
	}
	if len(fs.purging) != 0 {
		return ErrPurgeBusy
	}
	if err := fn(); err != nil || !change {
		return err
	}
	if destroying && snapshot.PoolUsers != nil {
		if err := fs.store.Update(func(d *model.State) error {
			forgetPool(d, name)
			return nil
		}); err != nil {
			return err
		}
	}
	fs.quotas = nil
	fs.invalidate(path)
	return nil
}
