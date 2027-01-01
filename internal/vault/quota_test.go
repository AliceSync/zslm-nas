package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func withQuota(t *testing.T, limit int64) *FS {
	t.Helper()
	fs := setup(t)
	ok(t, fs.Policy(nil, false, func(d *model.State) error {
		d.HomePool = "one"
		u := d.Users["bob"]
		u.Quota = limit
		d.Users["bob"] = u
		return nil
	}))
	return fs
}

func TestHomeQuotaSharesTrashAndMove(t *testing.T) {
	fs := withQuota(t, 10)
	ctx := t.Context()
	put := func(name, value string) error {
		_, e := fs.Put(ctx, "admin", name, strings.NewReader(value), WriteOptions{})
		return e
	}
	expect := func(n int64) {
		t.Helper()
		used, reserved, err := fs.Usage(ctx, "bob")
		if err != nil || reserved != 0 || used != n {
			t.Fatal(n, used, reserved, err)
		}
	}
	tooLarge := func(e error) {
		t.Helper()
		if !errors.Is(e, ErrQuota) {
			t.Fatal("quota", e)
		}
	}
	// bob has a general pool grant. This does not include other homes.
	if fs.store.Snapshot().Can("bob", "/one/user/admin", model.Browse) {
		t.Fatal("broad grant disclosed another personal directory")
	}
	if _, e := fs.Trash("admin", "/one/user/bob"); !errors.Is(e, ErrPolicy) {
		t.Fatal("home root not protected", e)
	}
	ok(t, fs.Mkdir("bob", "/one/user/bob/docs"))
	const f = "/one/user/bob/docs/log"
	ok(t, put(f, "123456"))
	expect(6)
	tooLarge(put("/one/user/bob/over", "12345"))
	tooLarge(fs.Copy(ctx, "bob", "/one/user/bob/docs", "/one/user/bob/copy"))
	ok(t, put("/one/admit", "12345"))
	tooLarge(fs.Move("admin", "/one/admit", "/one/user/bob/moved"))
	entry, e := fs.Stat("bob", f)
	ok(t, e)
	_, e = fs.Put(ctx, "bob", f, strings.NewReader("12345"), WriteOptions{ETag: entry.ETag})
	ok(t, e)
	ok(t, fs.Copy(ctx, "bob", "/one/user/bob/docs", "/one/user/bob/copy"))
	expect(10)
	entry, e = fs.Stat("bob", f)
	ok(t, e)
	_, e = fs.Put(ctx, "bob", f, strings.NewReader("123456"), WriteOptions{ETag: entry.ETag})
	tooLarge(e)
	bin, e := fs.Trash("admin", "/one/user/bob/docs")
	ok(t, e)
	expect(10)
	fs = New(fs.base, fs.store)
	expect(10)
	tooLarge(put("/one/user/bob/blocked", "1"))
	ok(t, fs.Restore("admin", bin.ID, false))
	bin, e = fs.Trash("bob", "/one/user/bob/docs")
	ok(t, e)
	ok(t, fs.Restore("bob", bin.ID, true))
	expect(5)
	ok(t, fs.Move("bob", "/one/admit", "/one/user/bob/moved"))
	expect(10)
	ok(t, fs.Move("admin", "/one/user/bob/moved", "/one/out"))
	expect(5)
	if _, e := os.Stat(filepath.Join(fs.base, "one/data/user/bob/over")); !os.IsNotExist(e) {
		t.Fatal("overflow published")
	}
}

func TestQuotaReservationsAndConcurrency(t *testing.T) {
	fs := withQuota(t, 8)
	ctx := t.Context()
	up := NewUploads(fs)
	j, e := up.Begin("x", "bob", "/one/user/bob/chunks", 7)
	ok(t, e)
	if _, e = up.Begin("y", "bob", "/one/user/bob/chunks2", 2); !errors.Is(e, ErrQuota) {
		t.Fatal(e)
	}
	if _, e = fs.Put(ctx, "admin", "/one/user/bob/share", strings.NewReader("12"), WriteOptions{}); !errors.Is(e, ErrQuota) {
		t.Fatal(e)
	}
	_, e = up.Cancel("x", j.ID)
	ok(t, e)
	var wg sync.WaitGroup
	var success atomic.Int32
	ready := make(chan struct{})
	for i := range 12 {
		wg.Go(func() {
			<-ready
			_, e := fs.Put(ctx, "bob", "/one/user/bob/"+string(rune('a'+i)), strings.NewReader("1234"), WriteOptions{})
			if e == nil {
				success.Add(1)
			} else if !errors.Is(e, ErrQuota) && !errors.Is(e, ErrChanged) {
				t.Error(e)
			}
		})
	}
	close(ready)
	wg.Wait()
	used, r, e := fs.Usage(ctx, "bob")
	ok(t, e)
	if success.Load() != 2 || used != 8 || r != 0 {
		t.Fatal(success.Load(), used, r)
	}
}

func TestQuotaChangeRevokesUnpublishedWrite(t *testing.T) {
	fs := withQuota(t, 100)
	_, e := fs.Put(t.Context(), "bob", "/one/user/bob/partial", strings.NewReader("example"), WriteOptions{Progress: func(_ int64) {
		ok(t, fs.Policy(nil, false, func(d *model.State) error {
			u := d.Users["bob"]
			u.Quota = 2
			d.Users["bob"] = u
			return nil
		}))
	}})
	if !errors.Is(e, ErrChanged) {
		t.Fatal(e)
	}
	used, r, e := fs.Usage(t.Context(), "bob")
	ok(t, e)
	if used != 0 || r != 0 {
		t.Fatal(used, r)
	}
}

func TestNoHomeTakeoverOrPartialAccount(t *testing.T) {
	fs := setup(t)
	ok(t, os.MkdirAll(filepath.Join(fs.base, "two/data/user/bob"), 0700))
	ok(t, os.WriteFile(filepath.Join(fs.base, "two/data/user/bob/imported"), []byte("existing"), 0600))
	e := fs.Policy(nil, false, func(d *model.State) error { d.HomePool = "two"; return nil })
	if e == nil || fs.store.Snapshot().HomePool != "" {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(fs.base, "two/data/user/admin")); !os.IsNotExist(e) {
		t.Fatal("not rolled back")
	}
	if _, e = os.Stat(filepath.Join(fs.base, "two/data/user/bob/imported")); e != nil {
		t.Fatal(e)
	}
}
