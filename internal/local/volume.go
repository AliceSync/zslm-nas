package local

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

// Revision is a cheap wake-up hint for asynchronous MD publication. It is
// never used to authorize access. Reconciliation still verifies every mount.
func (r Registry) Revision() int64 {
	if info, err := os.Stat(string(r)); err == nil && info.IsDir() {
		return info.ModTime().UnixNano()
	}
	return 0
}

func (r Registry) file(vol string) string { return filepath.Join(string(r), "ready-"+vol) }
func (r Registry) Publish(base, vol string, uid, gid int, identity string) error {
	if !volumeName.MatchString(vol) || !secure.Hex(identity, 32) {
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
	if e = secure.Replace(file, []byte(v+identity)); e != nil {
		return e
	}
	return os.Chmod(file, 0644)
}

func (r Registry) identity(vol string, info os.FileInfo, uid, gid int) (string, error) {
	if !volumeName.MatchString(vol) {
		return "", ErrVolume
	}
	expected, e := stamp(info, uid, gid)
	if e != nil {
		return "", ErrVolume
	}
	got, e := os.ReadFile(r.file(vol))
	id, ok := strings.CutPrefix(string(got), expected)
	if e != nil || !ok || !secure.Hex(id, 32) {
		return "", ErrVolume
	}
	return id, nil
}

func (r Registry) Match(vol string, info os.FileInfo, uid, gid int, expected string) bool {
	got, e := r.identity(vol, info, uid, gid)
	return e == nil && got == expected
}

// Identity ties the live descriptor to a persistent, agent-issued
// registration. Device and inode numbers can repeat after reformatting.
func (r Registry) Identity(vol string, data *os.File) (string, error) {
	info, e := data.Stat()
	if e != nil {
		return "", ErrVolume
	}
	return r.identity(vol, info, os.Geteuid(), os.Getegid())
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
