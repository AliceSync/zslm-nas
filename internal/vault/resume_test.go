package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func always() bool { return true }
func addFrame(u *Uploads, p Progress, data string) (Progress, error) {
	return u.Append(context.Background(), "alice-session", p.ID, p.Offset, int64(len(data)), p.Prefix, secure.Digest(data), strings.NewReader(data), always)
}
func TestResumableIdentityAndReceipts(t *testing.T) {
	fs := setup(t)
	u := NewUploads(fs)
	defer u.Sweep(func(string) bool { return false })
	const owner = "alice-session"
	const name = "/one/影像.iso"
	original, e := u.Begin(owner, "bob", name, ChunkSize+5)
	ok(t, e)
	if !secure.Hex(original.ID, 24) || original.Offset != 0 || original.Chunk != ChunkSize || len(u.List("someone-else")) != 0 {
		t.Fatal(original)
	}
	if _, e = u.Begin(owner, "bob", name, ChunkSize+7); !errors.Is(e, ErrChanged) {
		t.Fatal("size change", e)
	}
	if _, e = u.Get("stranger", original.ID); !errors.Is(e, os.ErrPermission) {
		t.Fatal("status stolen", e)
	}
	if _, e = u.Cancel("stranger", original.ID); !errors.Is(e, os.ErrPermission) {
		t.Fatal("cancel stolen", e)
	}
	first := strings.Repeat("z", ChunkSize)
	if _, e = u.Append(t.Context(), "stranger", original.ID, 0, ChunkSize, original.Prefix, secure.Digest(first), strings.NewReader(first), always); !errors.Is(e, os.ErrPermission) {
		t.Fatal("frame stolen")
	}
	if _, e = addFrame(u, original, "short"); !errors.Is(e, ErrChanged) {
		t.Fatal("accepted short frame")
	}
	if _, e = u.Append(t.Context(), owner, original.ID, 0, ChunkSize, original.Prefix, secure.Digest("wrong"), strings.NewReader(first), always); !errors.Is(e, ErrHash) {
		t.Fatal("bad digest", e)
	}
	if _, e = u.Append(t.Context(), owner, original.ID, 0, ChunkSize, original.Prefix, secure.Digest(first), strings.NewReader("short"), always); !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal("broken connection", e)
	}
	progress, e := u.Get(owner, original.ID)
	ok(t, e)
	if progress != original {
		t.Fatal("advanced on failure", progress)
	}
	progress, e = addFrame(u, original, first)
	ok(t, e)
	digest := sha256.Sum256([]byte(first))
	expected := sha256.Sum256(append(make([]byte, 32), digest[:]...))
	if progress.Prefix != hex.EncodeToString(expected[:]) || progress.Offset != ChunkSize {
		t.Fatal(progress)
	}
	if _, e = fs.Stat("admin", name); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("partial file visible")
	}
	if _, e = addFrame(u, original, first); !errors.Is(e, ErrChanged) {
		t.Fatal("accepted replay")
	}
	resumed, e := u.Begin(owner, "bob", name, ChunkSize+5)
	ok(t, e)
	if resumed != progress {
		t.Fatal("lost offset")
	}
	bad := resumed
	bad.Prefix = original.Prefix
	if _, e = addFrame(u, bad, "hello"); !errors.Is(e, ErrChanged) {
		t.Fatal("mixed uploads")
	}
	finished, e := addFrame(u, resumed, "hello")
	ok(t, e)
	if finished.SHA256 != secure.Digest(first+"hello") || finished.Offset != finished.Size || len(u.List(owner)) != 0 {
		t.Fatal(finished)
	}
	receipt, e := u.Get(owner, resumed.ID)
	ok(t, e)
	if receipt != finished {
		t.Fatal("lost receipt", receipt)
	}
	if _, e = addFrame(u, resumed, "hello"); !errors.Is(e, ErrChanged) {
		t.Fatal("duplicate last frame")
	}
	f, _, e := fs.Read("bob", name)
	ok(t, e)
	defer f.Close()
	all, e := io.ReadAll(f)
	ok(t, e)
	if !bytes.Equal(all, []byte(first+"hello")) {
		t.Fatal("invalid data")
	}
}

type blockingFrame struct {
	start   chan struct{}
	release chan struct{}
	val     string
}

func (r *blockingFrame) Read(b []byte) (int, error) {
	close(r.start)
	<-r.release
	return copy(b, r.val), io.EOF
}

func TestCancellationPolicyAndNoOverwriting(t *testing.T) {
	for _, op := range []string{"cancel", "logout", "revoke", "concurrent-create", "parent-moved", "authorization"} {
		t.Run(op, func(t *testing.T) {
			fs := setup(t)
			u := NewUploads(fs)
			defer u.Sweep(func(string) bool { return false })
			ok(t, fs.Mkdir("bob", "/one/a"))
			p, e := u.Begin("alice-session", "bob", "/one/a/f", 3)
			ok(t, e)
			r := &blockingFrame{make(chan struct{}), make(chan struct{}), "abc"}
			ended := make(chan error, 1)
			valid := true
			go func() {
				_, err := u.Append(t.Context(), "alice-session", p.ID, 0, 3, p.Prefix, secure.Digest("abc"), r, func() bool { return valid })
				ended <- err
			}()
			select {
			case <-r.start:
			case <-time.After(2 * time.Second):
				t.Fatal("read did not start")
			}
			if _, e = addFrame(u, p, "abc"); !errors.Is(e, ErrBusy) {
				t.Fatal("same slot written twice", e)
			}
			switch op {
			case "cancel":
				_, e = u.Cancel("alice-session", p.ID)
				ok(t, e)
			case "logout":
				u.Sweep(func(string) bool { return false })
			case "revoke":
				ok(t, fs.Policy(nil, false, func(d *model.State) error { d.Rules = nil; return nil }))
			case "concurrent-create":
				_, e = fs.Put(t.Context(), "admin", p.Path, strings.NewReader("keep"), WriteOptions{})
				ok(t, e)
			case "parent-moved":
				ok(t, fs.Move("admin", "/one/a", "/one/previous"))
				ok(t, fs.Mkdir("admin", "/one/a"))
			case "authorization":
				valid = false
			}
			close(r.release)
			select {
			case e = <-ended:
				if e == nil {
					t.Fatal("unauthorized publication", op)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("deadlock")
			}
			if op == "concurrent-create" {
				f, _, e := fs.Read("admin", p.Path)
				ok(t, e)
				defer f.Close()
				got, e := io.ReadAll(f)
				ok(t, e)
				if string(got) != "keep" {
					t.Fatal("overwritten")
				}
			} else if _, e = fs.Stat("admin", p.Path); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("partial was published", e)
			}
			u.Sweep(func(string) bool { return false })
			items, e := os.ReadDir(filepath.Join(fs.base, "one", "data", stagingName))
			ok(t, e)
			if len(items) != 0 {
				t.Fatal("staged data leaked", items)
			}
		})
	}
}
func TestResumeLimits(t *testing.T) {
	fs := setup(t)
	u := NewUploads(fs)
	for _, size := range []int64{0, -1, MaxFile + 1} {
		if _, e := u.Begin("s", "bob", "/one/big", size); !errors.Is(e, ErrLimit) {
			t.Fatal(size, e)
		}
	}
	if _, e := u.Begin("s", "bob", "/two/f", 1); !errors.Is(e, os.ErrPermission) {
		t.Fatal("cross-volume", e)
	}
	for _, path := range []string{"/one/1", "/one/2"} {
		_, e := u.Begin("s", "bob", path, 1)
		ok(t, e)
	}
	if _, e := u.Begin("another", "bob", "/one/3", 1); !errors.Is(e, ErrBusy) {
		t.Fatal("user limit")
	}
	for _, job := range u.items {
		job.Updated = time.Now().Add(-time.Hour)
	}
	u.Sweep(func(string) bool { return true })
	if len(u.List("s")) != 0 {
		t.Fatal("expired data retained")
	}
}

func TestVolumePendingScope(t *testing.T) {
	u := NewUploads(setup(t))
	p, e := u.Begin("alice-session", "bob", "/one/some.iso", 4)
	ok(t, e)
	if len(u.PendingVolume("on", true)) > 0 || len(u.PendingVolume("../one", true)) > 0 {
		t.Fatal("invalid volume matched")
	}
	ids := u.PendingVolume("one", false)
	if len(ids) != 1 || ids[0] != p.ID {
		t.Fatal(ids)
	}
	u.PendingVolume("one", true)
	if len(u.PendingVolume("one", false)) != 0 || len(u.List("alice-session")) != 0 {
		t.Fatal("job still open")
	}
}
