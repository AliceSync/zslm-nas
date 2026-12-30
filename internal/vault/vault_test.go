package vault

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func setup(t *testing.T) *FS {
	t.Helper()
	dir := t.TempDir()
	s, e := model.Open(filepath.Join(dir, "state"))
	if e != nil {
		t.Fatal(e)
	}
	e = s.Update(func(d *model.State) error {
		d.Users["admin"] = model.Account{Role: "admin", Revision: 1, Password: secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}}
		d.Users["bob"] = model.Account{Role: "member", Revision: 1, Password: secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}}
		d.Rules = []model.Rule{{Subject: "user:bob", Path: "/one", Allow: model.All}}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"one", "two"} {
		if e = os.MkdirAll(filepath.Join(dir, "volumes", name, "data"), 0700); e != nil {
			t.Fatal(e)
		}
	}
	return New(filepath.Join(dir, "volumes"), s)
}
func ok(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func TestLifecycle(t *testing.T) {
	fs := setup(t)
	ctx := context.Background()
	out, e := fs.List("bob", "/")
	ok(t, e)
	if len(out) != 1 || out[0].Path != "/one" || out[0].Free == 0 {
		t.Fatal(out)
	}
	ok(t, fs.Mkdir("bob", "/one/旅行"))
	p := "/one/旅行/记事.txt"
	_, e = fs.Put(ctx, "bob", p, strings.NewReader("hello"), WriteOptions{})
	ok(t, e)
	i, e := fs.Stat("bob", p)
	ok(t, e)
	_, e = fs.Put(ctx, "bob", p, strings.NewReader("oops"), WriteOptions{})
	if !errors.Is(e, os.ErrExist) {
		t.Fatal(e)
	}
	_, e = fs.Put(ctx, "bob", p, strings.NewReader("oops"), WriteOptions{ETag: i.ETag, SHA256: "wrong"})
	if !errors.Is(e, ErrHash) {
		t.Fatal(e)
	}
	got, e := fs.Checksum(ctx, "bob", p)
	ok(t, e)
	if got != secure.Digest("hello") {
		t.Fatal(got)
	}
	_, e = fs.Put(ctx, "bob", p, strings.NewReader("world こんにちは"), WriteOptions{ETag: i.ETag})
	ok(t, e)
	_, e = fs.Put(ctx, "bob", p, strings.NewReader("stale"), WriteOptions{ETag: i.ETag})
	if !errors.Is(e, ErrChanged) {
		t.Fatal(e)
	}
	ok(t, fs.Copy(ctx, "admin", "/one/旅行", "/two/travel"))
	ok(t, fs.Move("admin", "/two/travel", "/two/photos"))
	var b bytes.Buffer
	ok(t, fs.Zip(ctx, "admin", "/two/photos", &b))
	z, e := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	ok(t, e)
	if len(z.File) != 1 || z.File[0].Name != "photos/记事.txt" {
		t.Fatal(z.File)
	}
	tr, e := fs.Trash("bob", "/one/旅行")
	ok(t, e)
	if _, e = fs.Stat("bob", p); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	list, e := fs.Bin("bob")
	ok(t, e)
	if len(list) != 1 || list[0].ID != tr.ID {
		t.Fatal(list)
	}
	ok(t, fs.Restore("bob", tr.ID, false))
	f, _, e := fs.Read("bob", p)
	ok(t, e)
	body, e := io.ReadAll(f)
	f.Close()
	ok(t, e)
	if string(body) != "world こんにちは" {
		t.Fatal(string(body))
	}
	tr, e = fs.Trash("bob", "/one/旅行")
	ok(t, e)
	ok(t, fs.Restore("bob", tr.ID, true))
	if e = fs.Restore("bob", tr.ID, false); e == nil {
		t.Fatal("restored after purge")
	}
}

func TestLinksAndACL(t *testing.T) {
	fs := setup(t)
	dir := filepath.Join(fs.base, "one/data")
	secret := filepath.Join(fs.base, "two/data/private")
	ok(t, os.WriteFile(secret, []byte("secret"), 0600))
	ok(t, os.Symlink(secret, filepath.Join(dir, "symlink")))
	ok(t, os.Symlink("../..", filepath.Join(dir, "up")))
	ok(t, os.Link(secret, filepath.Join(dir, "hard")))
	ok(t, syscall.Mkfifo(filepath.Join(dir, "pipe"), 0600))
	ok(t, os.Symlink("inside", filepath.Join(dir, "alias")))
	ok(t, fs.Mkdir("admin", "/one/inside"))
	for _, p := range []string{"symlink", "up/two/data/private", "hard", "pipe", "alias", "../data", "./inside", ".zslmnas-pending-x"} {
		if _, e := fs.Stat("bob", "/one/"+p); e == nil {
			t.Error("unsafe", p)
		}
	}
	list, e := fs.List("bob", "/one")
	ok(t, e)
	if len(list) != 1 || list[0].Name != "inside" {
		t.Fatal(list)
	}
	ok(t, fs.Policy([]string{"/one/inside"}, true, func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Path: "/one/inside", Subject: "user:bob", Deny: model.Read})
		return nil
	}))
	if e = fs.Move("admin", "/one/inside", "/one/moved"); !errors.Is(e, ErrPolicy) {
		t.Fatal(e)
	}
	if _, e = fs.Trash("admin", "/one/inside"); !errors.Is(e, ErrPolicy) {
		t.Fatal(e)
	}
	if _, e = fs.Trash("bob", "/two/private"); !errors.Is(e, os.ErrPermission) {
		t.Fatal(e)
	}
}

func TestRevokeAndNoClobber(t *testing.T) {
	fs := setup(t)
	p := "/one/file"
	_, e := fs.Put(context.Background(), "bob", p, strings.NewReader("sample"), WriteOptions{Progress: func(_ int64) {
		ok(t, fs.Policy(nil, false, func(s *model.State) error { s.Rules = nil; return nil }))
	}})
	if !errors.Is(e, os.ErrPermission) {
		t.Fatal(e)
	}
	if items, e := fs.List("admin", "/one"); e != nil || len(items) > 0 {
		t.Fatal(items, e)
	}
	var wg sync.WaitGroup
	result := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := fs.Put(context.Background(), "admin", p, strings.NewReader("winner"), WriteOptions{})
			result <- e
		}()
	}
	wg.Wait()
	close(result)
	successes := 0
	for err := range result {
		if err == nil {
			successes++
		} else if !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatal(successes)
	}
}

func TestCancelledCopiesCleanUp(t *testing.T) {
	fs := setup(t)
	ok(t, fs.Mkdir("admin", "/one/a"))
	_, e := fs.Put(context.Background(), "admin", "/one/a/a", strings.NewReader("123"), WriteOptions{Limit: 2})
	if !errors.Is(e, ErrLimit) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = fs.Copy(ctx, "admin", "/one/a", "/two/a"); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	files, e := os.ReadDir(filepath.Join(fs.base, "two/data"))
	ok(t, e)
	if len(files) > 0 {
		t.Fatal(files)
	}
}

func TestStagingRecovery(t *testing.T) {
	fs := setup(t)
	stage := filepath.Join(fs.base, "one/data", stagingName)
	copyDir := filepath.Join(stage, "copy-"+secure.Random(16))
	ok(t, os.MkdirAll(copyDir, 0700))
	ok(t, os.WriteFile(filepath.Join(copyDir, "partial"), []byte("abandoned"), 0600))
	ok(t, os.WriteFile(filepath.Join(stage, "pending-"+secure.Random(16)), nil, 0600))
	ok(t, os.WriteFile(filepath.Join(stage, "different"), nil, 0600))
	_, e := fs.Put(context.Background(), "admin", "/one/safe", strings.NewReader("new"), WriteOptions{})
	ok(t, e)
	left, e := os.ReadDir(stage)
	ok(t, e)
	if len(left) != 1 || left[0].Name() != "different" {
		t.Fatal(left)
	}
	if _, e = fs.Stat("bob", "/one/.zslmnas-staging"); e == nil {
		t.Error("stage visible")
	}
}

func TestParentReplacedDuringStream(t *testing.T) {
	fs := setup(t)
	ok(t, fs.Mkdir("bob", "/one/folder"))
	_, e := fs.Put(context.Background(), "bob", "/one/folder/new", strings.NewReader("new"), WriteOptions{Progress: func(_ int64) {
		ok(t, fs.Move("admin", "/one/folder", "/one/other"))
		ok(t, fs.Mkdir("admin", "/one/folder"))
	}})
	if !errors.Is(e, ErrChanged) {
		t.Fatalf("want conflict, got %v", e)
	}
	for _, p := range []string{"/one/folder", "/one/other"} {
		list, e := fs.List("admin", p)
		if e != nil || len(list) != 0 {
			t.Fatal(p, list, e)
		}
	}
}

func TestCopyWatchScope(t *testing.T) {
	fs := setup(t)
	create := func(p string) { ok(t, fs.Mkdir("admin", p)) }
	create("/one/a")
	create("/one/a/b")
	w := fs.Watch("/one/a")
	defer w.Close()
	create("/one/ab")
	if w.changed.Load() {
		t.Fatal("reacted to unrelated subtree")
	}
	create("/one/a/b/c")
	if !w.changed.Load() {
		t.Fatal("missed nested change")
	}
	w.changed.Store(false)
	ok(t, fs.Move("admin", "/one/a/b/c", "/one/d"))
	if !w.changed.Load() {
		t.Fatal("missed move")
	}
}

func TestPreflightAndRevocation(t *testing.T) {
	fs := setup(t)
	ctx := context.Background()
	ok(t, fs.Mkdir("admin", "/one/folder"))
	for _, name := range []string{"a", "b"} {
		_, e := fs.Put(ctx, "admin", "/one/folder/"+name, strings.NewReader("secret"), WriteOptions{})
		ok(t, e)
	}
	ok(t, fs.Policy(nil, false, func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Subject: "user:bob", Path: "/one/folder/b", Deny: model.Read})
		return nil
	}))
	var out bytes.Buffer
	if e := fs.Zip(ctx, "bob", "/one/folder", &out); !errors.Is(e, os.ErrPermission) || out.Len() != 0 {
		t.Fatal(e, out.Len())
	}
	if e := fs.CopyIf(ctx, "admin", "/one/folder", "/two/dir", "", func() bool { return false }); e == nil {
		t.Fatal("copy after revocation")
	}
	if _, e := fs.Stat("admin", "/two/dir"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
}

func TestStaleEntryCannotReplaceOrMoveNewData(t *testing.T) {
	fs := setup(t)
	ctx := context.Background()
	p := "/one/report"
	_, e := fs.Put(ctx, "bob", p, strings.NewReader("one"), WriteOptions{})
	ok(t, e)
	v, e := fs.Stat("bob", p)
	ok(t, e)
	_, e = fs.Put(ctx, "admin", p, strings.NewReader("second"), WriteOptions{ETag: v.ETag})
	ok(t, e)
	_, tErr := fs.TrashIf("bob", p, v.ETag)
	_, hErr := fs.ChecksumIf(ctx, "bob", p, v.ETag)
	for _, err := range []error{tErr, hErr, fs.CopyIf(ctx, "bob", p, "/one/copy", v.ETag, nil), fs.MoveIf("bob", p, "/one/rename", v.ETag)} {
		if !errors.Is(err, ErrChanged) {
			t.Fatal("no version conflict", err)
		}
	}
	items, e := fs.List("bob", "/one")
	if e != nil || len(items) != 1 || items[0].Size != 6 || items[0].Path != p {
		t.Fatal(items, e)
	}
	ok(t, fs.MoveIf("bob", p, "/one/new", items[0].ETag))
}
func TestArchiveStreamRechecksPolicy(t *testing.T) {
	fs := setup(t)
	r := fs.authorized(context.Background(), strings.NewReader("private"), "bob", "/one/shared")
	var b [1]byte
	if n, e := r.Read(b[:]); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	ok(t, fs.Policy(nil, false, func(s *model.State) error { s.Rules[0].Allow = model.Browse; return nil }))
	if n, e := r.Read(b[:]); !errors.Is(e, os.ErrPermission) || n != 0 {
		t.Fatal("revoked stream continued", n, e)
	}
}
func TestRevocationBeforePublishStopsLongWrite(t *testing.T) {
	fs := setup(t)
	active := true
	n, e := fs.Put(context.Background(), "bob", "/one/long", bytes.NewReader(make([]byte, 9<<20)), WriteOptions{Authorize: func() bool { return active }, Progress: func(_ int64) { active = false }})
	if !errors.Is(e, os.ErrPermission) || n > 4<<20 {
		t.Fatalf("transferred %d, err %v", n, e)
	}
	if _, err := fs.Stat("bob", "/one/long"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("uncommitted payload visible", err)
	}
}

func TestVolumeInspectionIsReadOnlyAndStopsAtActiveTool(t *testing.T) {
	fs := setup(t)
	watch := fs.Watch("/one/input")
	defer watch.Close()
	noop := func() error { return nil }
	if err := fs.CheckVolume("one", false, noop); err != nil || watch.Changed() {
		t.Fatal("preview invalidated an active operation", err)
	}
	if err := fs.store.Update(func(d *model.State) error {
		d.Plugins["index"] = model.Grant{User: "bob", Source: "/one/input", Enabled: true, Generation: secure.Random(16)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []func(string, bool, func() error) error{fs.CheckVolume, fs.ChangeVolume} {
		if err := op("one", false, func() error { t.Fatal("unmounted under live tool"); return nil }); err == nil || watch.Changed() {
			t.Fatal("did not block", err)
		}
	}
	if err := fs.store.Update(func(d *model.State) error {
		g := d.Plugins["index"]
		g.Enabled = false
		d.Plugins["index"] = g
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := fs.ChangeVolume("one", false, noop); err != nil || !watch.Changed() {
		t.Fatal("stopped tool prevented offline", err)
	}
	if !errors.Is(fs.RemoveVolume("one", noop), ErrPolicy) {
		t.Fatal("offline grant was orphaned")
	}
}
