package host

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

// Only the broker, never a scanner worker, can open this service directory.
// Both parent directories remain root-owned outside the exported data tree.
func makeReportStorage(point string, loc shop.Location, uid, gid int) (model.ToolStorage, error) {
	var pin model.ToolStorage
	if !loc.Valid() || loc.Pool == "" || uid < 0 || gid < 0 {
		return pin, errAppLocation
	}
	base, err := local.SystemDir(point, true)
	if err != nil {
		return pin, err
	}
	path := filepath.Join(base, "tools")
	if err = os.Mkdir(path, 0700); err == nil {
		if err = os.Lchown(path, uid, gid); err != nil {
			_ = os.Remove(path)
			return pin, err
		}
	} else if !os.IsExist(err) {
		return pin, err
	}
	parent, e := os.Lstat(base)
	f, err := os.Lstat(path)
	if err != nil || e != nil || !f.IsDir() || f.Mode().Perm() != 0700 {
		return pin, errAppLocation
	}
	s := f.Sys().(*syscall.Stat_t)
	if s.Dev != parent.Sys().(*syscall.Stat_t).Dev || s.Uid != uint32(uid) || s.Gid != uint32(gid) || s.Ino == 0 {
		return pin, errAppLocation
	}
	return model.ToolStorage{Pool: loc.Pool, Registration: loc.Registration, Inode: s.Ino}, nil
}
