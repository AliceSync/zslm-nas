//go:build linux && (amd64 || arm64)

package vault

import (
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Debian 13 systemd's RestrictSUIDSGID deliberately returns ENOSYS for
// openat2. Keep that restriction. Traverse one component at a time, never
// follow a link and require every pinned descriptor to share the mount
// identity of the anchor. Do not retry EPERM, ELOOP, EXDEV or other errors.
const (
	oPath        = 0x200000
	atEmptyPath  = 0x1000
	statxMountID = 0x1000
)

// Linux UAPI struct statx is 256 bytes. stx_mnt_id is at offset 0x90 on
// both supported ABIs. The anchor remains open, preventing ID reuse.
func mountID(fd int) (uint64, error) {
	nr := uintptr(332)
	if runtime.GOARCH == "arm64" {
		nr = 291
	}
	var st struct {
		Mask uint32
		_    [140]byte
		ID   uint64
		_    [104]byte
	}
	var empty byte
	_, _, e := syscall.Syscall6(nr, uintptr(fd), uintptr(unsafe.Pointer(&empty)), atEmptyPath, statxMountID, uintptr(unsafe.Pointer(&st)), 0)
	if e != 0 {
		return 0, e
	}
	if st.Mask&statxMountID == 0 || st.ID == 0 {
		return 0, ErrUnsafe
	}
	return st.ID, nil
}
func sameMount(fd int, want uint64) error {
	got, e := mountID(fd)
	if e != nil {
		return e
	}
	if got != want {
		return syscall.EXDEV
	}
	return nil
}

func safeType(st *syscall.Stat_t) bool {
	kind := st.Mode & syscall.S_IFMT
	return kind == syscall.S_IFDIR || kind == syscall.S_IFREG && st.Nlink == 1
}
func componentOpen(anchor *os.File, name string, flags int, mode uint32) (int, error) {
	defer runtime.KeepAlive(anchor)
	fd := int(anchor.Fd())
	mount, e := mountID(fd)
	if e != nil {
		return -1, e
	}
	own := false
	defer func() {
		if own {
			syscall.Close(fd)
		}
	}()
	const pin = oPath | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == "" || part == ".." || part == "." && name != "." {
			return -1, ErrUnsafe
		}
		if i == len(parts)-1 {
			break
		}
		child, e := syscall.Openat(fd, part, pin|syscall.O_DIRECTORY, 0)
		if e != nil {
			return -1, e
		}
		if own {
			syscall.Close(fd)
		}
		own, fd = true, child
		if e = sameMount(fd, mount); e != nil {
			return -1, e
		}
	}
	leaf := parts[len(parts)-1]
	create := flags == syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY && mode == 0600
	if !create && (mode != 0 || (flags != syscall.O_RDONLY && flags != syscall.O_RDONLY|syscall.O_DIRECTORY)) {
		return -1, ErrUnsafe
	}
	var before syscall.Stat_t
	if !create {
		// A path-only descriptor inspects the type without opening a device or
		// FIFO. Keep the inode pinned until the final descriptor is validated.
		object, e := syscall.Openat(fd, leaf, pin, 0)
		if e != nil {
			return -1, e
		}
		defer syscall.Close(object)
		if e = sameMount(object, mount); e != nil {
			return -1, e
		}
		if e = syscall.Fstat(object, &before); e != nil {
			return -1, e
		}
		if !safeType(&before) {
			return -1, ErrUnsafe
		}
	}
	target, e := syscall.Openat(fd, leaf, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOCTTY, mode)
	if e != nil {
		return -1, e
	}
	var after syscall.Stat_t
	if e = sameMount(target, mount); e == nil {
		e = syscall.Fstat(target, &after)
		if e == nil && (!safeType(&after) || !create && (before.Dev != after.Dev || before.Ino != after.Ino)) {
			e = ErrUnsafe
		}
	}
	if e != nil {
		syscall.Close(target)
		return -1, e
	}
	return target, nil
}
