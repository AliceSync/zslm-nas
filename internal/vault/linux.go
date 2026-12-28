//go:build linux && (amd64 || arm64)

// Package vault implements a descriptor-relative, single-filesystem namespace.
// The host owns the volume names and the directories above each data root.
// Only the NAS service should ever write inside data/ directly.
package vault

import (
	"errors"
	"io"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	sysOpenat2        = 437
	resolveNoXdev     = 0x01
	resolveNoSymlinks = 0x04
	resolveBeneath    = 0x08
	atRemovedir       = 0x200
)

type openHow struct{ Flags, Mode, Resolve uint64 }

func openAt(dir *os.File, name string, flags int, mode uint32) (*os.File, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	how := openHow{uint64(flags | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK), uint64(mode), resolveBeneath | resolveNoXdev | resolveNoSymlinks}
	fd, _, e := syscall.Syscall6(sysOpenat2, dir.Fd(), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
	runtime.KeepAlive(dir)
	if e == syscall.ENOSYS {
		value, err := componentOpen(dir, name, flags, mode)
		if err != nil {
			return nil, err
		}
		fd = uintptr(value)
	} else if e != 0 {
		return nil, e
	}
	f := os.NewFile(fd, name)
	fi, err := f.Stat()
	if err == nil && !fi.IsDir() && (!fi.Mode().IsRegular() || fi.Sys().(*syscall.Stat_t).Nlink != 1) {
		err = ErrUnsafe
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func directory(d *os.File, name string) (*os.File, error) {
	return openAt(d, name, syscall.O_DIRECTORY|syscall.O_RDONLY, 0)
}

func makeDir(d *os.File, name string) error {
	e := syscall.Mkdirat(int(d.Fd()), name, 0700)
	runtime.KeepAlive(d)
	if e == nil {
		e = d.Sync()
	}
	return e
}

func remove(d *os.File, name string, isDir bool) error {
	var flag uintptr
	if isDir {
		flag = atRemovedir
	}
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall(syscall.SYS_UNLINKAT, d.Fd(), uintptr(unsafe.Pointer(p)), flag)
	runtime.KeepAlive(d)
	if e != 0 {
		return e
	}
	return nil
}

func rename(old *os.File, a string, newDir *os.File, b string, replace bool) error {
	ap, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	bp, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	nr := uintptr(316)
	if runtime.GOARCH == "arm64" {
		nr = 276
	}
	var flag uintptr = 1 // RENAME_NOREPLACE
	if replace {
		flag = 0
	}
	_, _, e := syscall.Syscall6(nr, old.Fd(), uintptr(unsafe.Pointer(ap)), newDir.Fd(), uintptr(unsafe.Pointer(bp)), flag, 0)
	runtime.KeepAlive(old)
	runtime.KeepAlive(newDir)
	if e != 0 {
		return e
	}
	return errors.Join(newDir.Sync(), old.Sync())
}

// purge never interprets a child as a path and will not traverse symlinks.
func purge(d *os.File, name string, depth int) error {
	if depth > 70 {
		return ErrLimit
	}
	f, e := openAt(d, name, syscall.O_RDONLY, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil {
		return e
	}
	if fi.IsDir() {
		for {
			items, err := f.Readdirnames(128)
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if len(items) == 0 {
				break
			}
			for _, item := range items {
				if e = purge(f, item, depth+1); e != nil {
					return e
				}
			}
		}
	}
	return remove(d, name, fi.IsDir())
}

func available(d *os.File) (total, free int64, err error) {
	var st syscall.Statfs_t
	err = syscall.Fstatfs(int(d.Fd()), &st)
	runtime.KeepAlive(d)
	return int64(st.Blocks) * st.Bsize, int64(st.Bavail) * st.Bsize, err
}
