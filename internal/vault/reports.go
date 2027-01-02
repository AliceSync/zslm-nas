package vault

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// Only standalone tests and the private demo lack a publication registry.
func (fs *FS) ManagedPools() bool { return fs.volumeIdentity != nil }

// OpenReports pins an agent-issued, non-exported directory on the same
// mount as the published file root. Its descriptor must be held for every
// read or atomic replacement, so normal unmount cannot redirect a write.
func (fs *FS) OpenReports(pin model.ToolStorage) (*os.File, error) {
	if !fs.ManagedPools() || !pin.Valid() || fs.store.Snapshot().PoolIDs[pin.Pool] != pin.Registration {
		return nil, os.ErrPermission
	}
	const flags = syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	root, err := syscall.Open(filepath.Join(fs.base, pin.Pool), oPath|flags, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(root)
	data, err := syscall.Openat(root, "data", syscall.O_RDONLY|flags, 0)
	if err != nil {
		return nil, err
	}
	published := os.NewFile(uintptr(data), pin.Pool)
	defer published.Close()
	id, err := fs.volumeIdentity(pin.Pool, published)
	if err != nil || id != pin.Registration {
		return nil, os.ErrPermission
	}
	mount, err := mountID(data)
	if err != nil || sameMount(root, mount) != nil {
		return nil, os.ErrPermission
	}
	sys, err := syscall.Openat(root, "system", oPath|flags, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(sys)
	if sameMount(sys, mount) != nil {
		return nil, os.ErrPermission
	}
	dir, err := syscall.Openat(sys, "tools", syscall.O_RDONLY|flags, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if sameMount(dir, mount) != nil || syscall.Fstat(dir, &st) != nil || st.Ino != pin.Inode || st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) || st.Mode&0777 != 0700 {
		syscall.Close(dir)
		return nil, os.ErrPermission
	}
	return os.NewFile(uintptr(dir), pin.Pool+"/system/tools"), nil
}
