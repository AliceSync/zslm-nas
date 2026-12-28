//go:build linux && (amd64 || arm64)

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestComponentOpen(t *testing.T) {
	base := t.TempDir()
	ok(t, os.Mkdir(filepath.Join(base, "a"), 0700))
	ok(t, os.Symlink("a", filepath.Join(base, "alias")))
	ok(t, os.Symlink("regular", filepath.Join(base, "a/link")))
	ok(t, syscall.Mkfifo(filepath.Join(base, "a/fifo"), 0600))
	d, e := os.Open(base)
	ok(t, e)
	defer d.Close()
	n, e := componentOpen(d, "a/regular", syscall.O_CREAT|syscall.O_WRONLY|syscall.O_EXCL, 0600)
	ok(t, e)
	ok(t, syscall.Close(n))
	for _, p := range []string{".", "a", "a/regular"} {
		n, e = componentOpen(d, p, syscall.O_RDONLY, 0)
		ok(t, e)
		ok(t, syscall.Close(n))
	}
	for _, p := range []string{"", "a/..", "../a", "a/../a", "/a", "a//regular", "alias/regular", "a/link", "a/fifo", "a/./regular"} {
		if n, e := componentOpen(d, p, syscall.O_RDONLY, 0); e == nil {
			syscall.Close(n)
			t.Fatalf("accepted %q", p)
		}
	}
	ok(t, os.Link(filepath.Join(base, "a/regular"), filepath.Join(base, "hard")))
	if n, e = componentOpen(d, "a/regular", syscall.O_RDONLY, 0); !errors.Is(e, ErrUnsafe) {
		t.Fatal("allowed hardlink", e)
	}
	if n, e = componentOpen(d, "a/priv", syscall.O_CREAT|syscall.O_WRONLY|syscall.O_EXCL, 04755); !errors.Is(e, ErrUnsafe) {
		t.Fatal("invalid create mode", e)
	}
}

func TestComponentMountBoundary(t *testing.T) {
	root, e := os.Open("/")
	ok(t, e)
	defer root.Close()
	proc, e := os.Open("/proc")
	ok(t, e)
	defer proc.Close()
	a, e := mountID(int(root.Fd()))
	ok(t, e)
	b, e := mountID(int(proc.Fd()))
	ok(t, e)
	if a == b {
		t.Skip("procfs not mounted")
	}
	if _, e = componentOpen(root, "proc", syscall.O_RDONLY|syscall.O_DIRECTORY, 0); !errors.Is(e, syscall.EXDEV) {
		t.Fatal(e)
	}
	if _, e = componentOpen(root, "proc/version", syscall.O_RDONLY, 0); !errors.Is(e, syscall.EXDEV) {
		t.Fatal(e)
	}
}
