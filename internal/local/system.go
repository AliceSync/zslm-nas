package local

import (
	"os"
	"path/filepath"
	"syscall"
)

// SystemDir is outside data/, the only tree published to the file broker.
// Callers first pin the mounted pool. The common parent allows traversal to
// libvirt's group-restricted images, but not directory listing or mutation.
func SystemDir(point string, create bool) (string, error) {
	st, err := os.Lstat(point)
	root := uint32(os.Geteuid())
	if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != root || st.Mode().Perm()&0022 != 0 {
		return "", ErrVolume
	}
	dir := filepath.Join(point, "system")
	if create {
		if e := os.Mkdir(dir, 0711); e == nil {
			if err = os.Chmod(dir, 0711); err != nil {
				return "", err
			}
		} else if !os.IsExist(e) {
			return "", e
		}
	}
	sub, err := os.Lstat(dir)
	if err != nil || !sub.IsDir() || sub.Mode().Perm() != 0711 || sub.Sys().(*syscall.Stat_t).Uid != root || sub.Sys().(*syscall.Stat_t).Dev != st.Sys().(*syscall.Stat_t).Dev {
		return "", ErrVolume
	}
	return dir, nil
}
