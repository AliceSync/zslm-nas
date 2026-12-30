package vault

import (
	"errors"
	"os"

	"github.com/AliceSync/zslm-nas/internal/model"
)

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
	if !destroying {
		for _, grant := range snapshot.Plugins {
			if grant.Enabled && (model.Under(path, grant.Source) || grant.Output != "" && model.Under(path, grant.Output)) {
				return errors.New("已启用的存储工具仍依赖此池，请先在存储工具中停用相关服务")
			}
		}
	}
	if destroying && snapshot.Pinned(path) {
		return ErrPolicy
	}
	if len(fs.purging) != 0 {
		return ErrPurgeBusy
	}
	if err := fn(); err != nil || !change {
		return err
	}
	fs.quotas = nil
	fs.invalidate(path)
	return nil
}
