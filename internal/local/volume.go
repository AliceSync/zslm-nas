package local

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// A marker is published by the root agent in its own RuntimeDirectory only
// after checking the array, filesystem and directory identities. Device and
// inode have the same meaning inside the web service's mount namespace. A
// missing mount must never silently redirect writes onto the system disk.
const RuntimeDir = "/run/zslm-nas-agent"

var volumeName = regexp.MustCompile("^[a-z][a-z0-9_]{0,14}$")
var ErrVolume = errors.New("存储卷尚未通过主机身份检查")

func stamp(info os.FileInfo, uid, gid int) (string, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || int(st.Uid) != uid || int(st.Gid) != gid {
		return "", ErrVolume
	}
	return fmt.Sprintf("%x:%x\n", st.Dev, st.Ino), nil
}

type Registry string

func (r Registry) file(vol string) string { return filepath.Join(string(r), "ready-"+vol) }
func (r Registry) Publish(base, vol string, uid, gid int) error {
	if !volumeName.MatchString(vol) {
		return ErrVolume
	}
	dir := filepath.Join(base, vol)
	root, e := os.Lstat(dir)
	if e != nil || !root.IsDir() || root.Mode().Perm()&0022 != 0 || root.Sys().(*syscall.Stat_t).Uid != 0 {
		return ErrVolume
	}
	data, e := os.Lstat(filepath.Join(dir, "data"))
	if e != nil || data.Sys().(*syscall.Stat_t).Dev != root.Sys().(*syscall.Stat_t).Dev {
		return ErrVolume
	}
	v, e := stamp(data, uid, gid)
	if e != nil {
		return e
	}
	file := r.file(vol)
	if e = secure.Replace(file, []byte(v)); e != nil {
		return e
	}
	return os.Chmod(file, 0644)
}

func (r Registry) Match(vol string, info os.FileInfo, uid, gid int) bool {
	if !volumeName.MatchString(vol) {
		return false
	}
	expected, e := stamp(info, uid, gid)
	if e != nil {
		return false
	}
	got, e := os.ReadFile(r.file(vol))
	return e == nil && string(got) == expected
}

func (r Registry) Verify(vol string, data *os.File) error {
	info, e := data.Stat()
	if e != nil || !r.Match(vol, info, os.Geteuid(), os.Getegid()) {
		return ErrVolume
	}
	return nil
}

// HasMarker is only used to retract a stale publication. It does not
// authorize access, which always requires Match on a live descriptor.
func (r Registry) HasMarker(vol string) bool {
	if r == "" || !volumeName.MatchString(vol) || vol == "local" {
		return false
	}
	_, err := os.Lstat(r.file(vol))
	return !os.IsNotExist(err)
}

// Revoke closes the publication gate before a remount or detachment. A later
// mount must validate the hardware and filesystem before issuing a new stamp.
func (r Registry) Revoke(vol string) error {
	if !volumeName.MatchString(vol) || vol == "local" || r == "" {
		return ErrVolume
	}
	if err := os.Remove(r.file(vol)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
