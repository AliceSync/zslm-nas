package vault

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// The codec only translates a file descriptor/pipe into another stream.
// No path supplied by a user or by the archive is passed as an argument.
// prlimit, setpriv and bsdtar are from util-linux and libarchive-tools on
// Debian 13. Never retry without isolation if kernel support is missing.
var archiveProgram = "/usr/bin/bsdtar"
var errCodec = errors.New("压缩处理失败，请检查文件是否完整、未加密，以及系统的 libarchive-tools 和隔离支持")
var errNoCodec = errors.New("请先安装 Debian 的 libarchive-tools、util-linux 及其依赖")

// setpriv expects a native struct sock_filter array. Both target platforms
// are little endian. Restrict the helper before it handles any input.
func codecFilter() (*os.File, error) {
	f, e := os.CreateTemp("", "zslm-codec-")
	if e != nil {
		return nil, e
	}
	if e = os.Remove(f.Name()); e != nil {
		f.Close()
		return nil, e
	}
	arch := uint32(0xc000003e)
	if runtime.GOARCH == "arm64" {
		arch = 0xc00000b7
	}
	type ins struct {
		Code    uint16
		Yes, No uint8
		K       uint32
	}
	const deny = 0x50000 | uint32(syscall.EPERM)
	code := []ins{{0x20, 0, 0, 4}, {0x15, 1, 0, arch}, {6, 0, 0, deny}, {0x20, 0, 0, 0}, {0x35, 0, 1, 0x40000000}, {6, 0, 0, deny}}
	block := []uint32{syscall.SYS_SOCKET, syscall.SYS_SOCKETPAIR, syscall.SYS_CONNECT, syscall.SYS_BIND, syscall.SYS_SENDTO, syscall.SYS_SENDMSG,
		syscall.SYS_PTRACE, syscall.SYS_KILL, syscall.SYS_TKILL, syscall.SYS_TGKILL, syscall.SYS_CLONE, syscall.SYS_UNSHARE,
		syscall.SYS_MOUNT, syscall.SYS_REBOOT, syscall.SYS_KEYCTL, syscall.SYS_ADD_KEY, syscall.SYS_REQUEST_KEY,
		425, 426, 427, // io_uring
		424, 434, 435, 438, // pidfd_send_signal, pidfd_open, clone3, pidfd_getfd
	}
	if runtime.GOARCH == "amd64" {
		block = append(block, 57, 58, 310, 311, 321, 322)
	} else {
		block = append(block, 270, 271, 280, 281)
	}
	for _, nr := range block {
		code = append(code, ins{0x15, 0, 1, nr}, ins{6, 0, 0, deny})
	}
	code = append(code, ins{6, 0, 0, 0x7fff0000})
	if e = binary.Write(f, binary.LittleEndian, code); e == nil {
		_, e = f.Seek(0, 0)
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func (fs *FS) convert(ctx context.Context, format, to string, input io.Reader, consume func(io.Reader) error) error {
	for _, p := range []string{archiveProgram, "/usr/bin/prlimit", "/usr/bin/setpriv"} {
		if fi, e := os.Stat(p); e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
			return errNoCodec
		}
	}
	filter, e := codecFilter()
	if e != nil {
		return e
	}
	defer filter.Close()
	args := []string{"--as=536870912", "--cpu=3600", "--nofile=48", "--core=0", "--fsize=0", "--", "/usr/bin/setpriv",
		"--no-new-privs", "--seccomp-filter=/proc/self/fd/3", "--landlock-access", "fs",
		"--landlock-rule", "path-beneath:read-file,read-dir,execute:/usr/lib",
		"--landlock-rule", "path-beneath:read-file:/etc/ld.so.cache",
		"--landlock-rule", "path-beneath:read-file,execute:" + archiveProgram}
	cwd := "/"
	// 7-Zip output requires seekable scratch space. Restrict it to an empty
	// job directory on the destination volume. No read access to the pool.
	if format == "7z" {
		stage, err := fs.staging(to)
		if err != nil {
			return err
		}
		defer stage.Close()
		tmp := "copy-" + secure.Random(16)
		if e = makeDir(stage, tmp); e != nil {
			return e
		}
		defer purge(stage, tmp, 0)
		d, err := directory(stage, tmp)
		if err != nil {
			return err
		}
		defer d.Close()
		_, free, err := available(d)
		if err != nil {
			return err
		}
		if free <= MinReserve+(8<<20) {
			return ErrSpace
		}
		args[4] = "--fsize=" + strconv.FormatInt(min(MaxFile, (free-MinReserve)/2), 10)
		cwd = fmt.Sprintf("/proc/self/fd/%d", d.Fd())
		args = append(args, "--landlock-rule", "path-beneath:make-reg,read-file,write-file,remove-file,truncate:.")
	}
	args = append(args, "--", archiveProgram, "-Pc", "-f", "-", "--no-acls", "--no-xattrs", "--no-fflags")
	switch format {
	case "pax":
		args = append(args, "--format=pax")
	case "zip":
		args = append(args, "--format=zip")
	case "tar.gz":
		args = append(args, "--format=pax", "-z")
	case "7z":
		args = append(args, "--format=7zip")
	default:
		return ErrPath
	}
	args = append(args, "@-")
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(child, "/usr/bin/prlimit", args...)
	cmd.Stdin = input
	cmd.ExtraFiles = []*os.File{filter}
	cmd.Dir = cwd
	cmd.Env = []string{"LC_ALL=C.UTF-8", "LANG=C.UTF-8", "HOME=/", "TMPDIR=.", "PATH=/nonexistent"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 3 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return errNoCodec
	}
	err = consume(out)
	if err != nil {
		cancel()
	}
	_ = out.Close()
	wait := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if wait != nil {
		return errCodec
	}
	return nil
}
