package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// All executables are selected from absolute paths in the signed Debian
// packages. Neither the service PATH nor a request can select an executable.
const (
	lsblk      = "/usr/bin/lsblk"
	wipefs     = "/usr/sbin/wipefs"
	blkid      = "/usr/sbin/blkid"
	mdadm      = "/usr/sbin/mdadm"
	zpool      = "/usr/sbin/zpool"
	zfs        = "/usr/sbin/zfs"
	umount     = "/usr/bin/umount"
	mkfs       = "/usr/sbin/mkfs.ext4"
	mount      = "/usr/bin/mount"
	smartctl   = "/usr/sbin/smartctl"
	systemctl  = "/usr/bin/systemctl"
	journalctl = "/usr/bin/journalctl"
	virsh      = "/usr/bin/virsh"
)

type runner interface {
	run(context.Context, time.Duration, io.Reader, string, ...string) ([]byte, error)
}
type commands struct{}

// Keep the buffer private so io.Copy from a pipe cannot promote ReadFrom
// and silently bypass Write and its byte budget.
type capped struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (b *capped) Write(p []byte) (int, error) {
	n := len(p)
	if n > b.limit {
		b.exceeded = true
		p = p[:b.limit]
	}
	b.limit -= len(p)
	b.buf.Write(p)
	return n, nil
}
func (commands) run(ctx context.Context, timeout time.Duration, in io.Reader, cmd string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(ctx, cmd, args...)
	c.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin", "SYSTEMD_PAGER=", "HOME=/", "LIBVIRT_DEFAULT_URI=qemu:///system"}
	c.WaitDelay = 2 * time.Second
	c.Stdin = in
	out := &capped{limit: 2 << 20}
	stderr := &capped{limit: 2048}
	c.Stdout = out
	c.Stderr = stderr
	err := c.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if out.exceeded {
		return nil, errors.New("命令输出过大")
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		if msg != "" {
			err = fmt.Errorf("%w (%s)", err, msg)
		}
	}
	return out.buf.Bytes(), err
}

func available(file string) bool {
	st, e := os.Stat(file)
	return e == nil && st.Mode().IsRegular() && st.Mode()&0111 != 0
}

func features() Features {
	_, e := os.Stat("/dev/kvm")
	ext4 := available(mkfs) && available(wipefs) && available(blkid)
	f := Features{Single: ext4, RAID: ext4 && available(mdadm), SMART: available(smartctl), Libvirt: available(virsh), KVM: e == nil}
	f.XFS = available(mkfsXFS) && available(repairXFS) && available(wipefs) && available(blkid)
	f.UEFI = firmwareReady()
	f.Passt = available("/usr/bin/passt")
	f.DHCP = available("/usr/sbin/dnsmasq")
	f.detectZFS()
	return f
}
