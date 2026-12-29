package vault

import (
	"os"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// Keep the policy snapshot and the namespace stable through the host's
// final identity check. Open descriptors still prevent an ordinary unmount.
func (fs *FS) RemoveVolume(name string, fn func() error) error {
	if name == "local" || !model.Name(name) {
		return os.ErrPermission
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	path := "/" + name
	if fs.store.Snapshot().Pinned(path) {
		return ErrPolicy
	}
	if len(fs.purging) != 0 {
		return ErrPurgeBusy
	}
	if err := fn(); err != nil {
		return err
	}
	fs.invalidate(path)
	return nil
}
