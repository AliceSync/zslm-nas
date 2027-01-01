package vault

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestPersonalDirectoriesAreProvisionedOnMountedPools(t *testing.T) {
	fs := setup(t)
	mounted := map[string]bool{}
	fs.checkVolume = func(pool string, _ *os.File) error {
		if mounted[pool] {
			return nil
		}
		return os.ErrNotExist
	}
	ok(t, fs.RefreshHomes())
	if fs.store.Snapshot().Home("admin") != "" || len(fs.VisibleHomes("bob")) != 0 {
		t.Fatal("published missing pool")
	}
	// An imported folder bearing the same login might have a different owner.
	ok(t, os.MkdirAll(filepath.Join(fs.base, "two/data/user/bob/private"), 0700))
	mounted["one"], mounted["two"] = true, true
	ok(t, fs.RefreshHomes())
	s := fs.store.Snapshot()
	if !slices.Equal(s.Homes("admin"), []string{"/one/user/admin", "/two/user/admin"}) || !slices.Equal(s.Homes("bob"), []string{"/one/user/bob"}) {
		t.Fatal(s.PoolUsers)
	}
	if _, e := fs.Stat("personal:bob", "/two/user/bob/private"); !errors.Is(e, os.ErrPermission) {
		t.Fatal("foreign home assigned", e)
	}
	for _, p := range []string{"/one/system", "/two/system", "/one/user", "/two/user"} {
		info, e := fs.Stat("admin", p)
		if e != nil || !info.Dir {
			t.Fatal(p, e)
		}
		if _, e = fs.Trash("admin", p); !errors.Is(e, ErrPolicy) {
			t.Fatal(p, e)
		}
	}
	for _, p := range []string{"/one/user/new", "/one/new", "/one/user/admin/new", "/one/system/new"} {
		if e := fs.Mkdir("personal:bob", p); e == nil {
			t.Fatal("broad root grant changed a protected path", p)
		}
	}
	ok(t, fs.RefreshHomes())
	if s != fs.store.Snapshot() {
		t.Fatal("refresh changed existing assignments")
	}
	delete(mounted, "one")
	if len(fs.VisibleHomes("admin")) != 1 || len(fs.VisibleHomes("bob")) != 0 {
		t.Fatal("offline root visible")
	}
	if e := fs.Mkdir("bob", "/one/user/bob/elsewhere"); e == nil {
		t.Fatal("fell through to system disk")
	}
	mounted["one"] = true
	if len(fs.VisibleHomes("admin")) != 2 {
		t.Fatal("online root not restored")
	}
}
func TestOwnedToolDirectoriesFollowFolderPolicy(t *testing.T) {
	fs := setup(t)
	ok(t, fs.RefreshHomes())
	ok(t, fs.Mkdir("admin", "/one/project"))
	ok(t, fs.Mkdir("admin", "/one/project/peer"))
	ok(t, fs.Mkdir("admin", "/one/shared"))
	ok(t, fs.Policy(nil, false, func(s *model.State) error {
		s.Folders = map[string]model.FolderPolicy{"/one/project": {Owner: "bob"}, "/one/project/peer": {Owner: "admin"}}
		return nil
	}))
	s := fs.store.Snapshot()
	if !slices.Equal(s.ToolRoots("bob"), []string{"/one/project", "/one/user/bob", "/two/user/bob"}) {
		t.Fatal(s.ToolRoots("bob"))
	}
	if !s.Can("bob", "/one/shared", model.Browse|model.Read) {
		t.Fatal("fixture missing shared grant")
	}
	ok(t, fs.Policy(nil, false, func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Path: "/one/project", Subject: "user:bob", Deny: model.Read})
		return nil
	}))
	if slices.Contains(fs.store.Snapshot().ToolRoots("bob"), "/one/project") {
		t.Fatal("lost read rights, still indexed")
	}
}

func TestReusedPoolNameCannotInheritHomes(t *testing.T) {
	fs := setup(t)
	bound := strings.Repeat("a", 64)
	fs.volumeIdentity = func(pool string, _ *os.File) (string, error) {
		if pool == "two" && bound != "" {
			return bound, nil
		}
		return "", os.ErrNotExist
	}
	ok(t, fs.RefreshHomes())
	const home = "/two/user/bob"
	ok(t, fs.Mkdir("personal:bob", home+"/original"))
	// A reboot can briefly withdraw a publication; same ID keeps ownership.
	id := bound
	bound = ""
	ok(t, fs.RefreshHomes())
	if len(fs.VisibleHomes("bob")) != 0 {
		t.Fatal("offline home remained visible")
	}
	bound = id
	ok(t, fs.RefreshHomes())
	if _, err := fs.Stat("personal:bob", home+"/original"); err != nil {
		t.Fatal(err)
	}
	// Simulate a host-side change followed by an interrupted policy cleanup.
	// Even device, directory inode and login are unchanged.
	bound = strings.Repeat("b", 64)
	if _, err := fs.Stat("personal:bob", home+"/original"); err == nil {
		t.Fatal("exposed before reconciliation")
	}
	ok(t, fs.RefreshHomes())
	if len(fs.VisibleHomes("bob")) != 0 || fs.store.Snapshot().PoolIDs["two"] != bound {
		t.Fatal("reused an orphan assignment")
	}
	if _, err := fs.Stat("personal:bob", home+"/original"); !errors.Is(err, os.ErrPermission) {
		t.Fatal("adopted old login", err)
	}
	ok(t, fs.Move("admin", home, "/two/saved"))
	ok(t, fs.RefreshHomes())
	if len(fs.VisibleHomes("bob")) != 1 {
		t.Fatal("missing new private directory")
	}
	if _, err := fs.Stat("personal:bob", home+"/original"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("new directory is not empty", err)
	}
	if _, err := fs.Stat("admin", "/two/saved/original"); err != nil {
		t.Fatal("lost orphan", err)
	}
	ok(t, fs.RemoveVolume("two", func() error { return nil }))
	if _, ok := fs.store.Snapshot().PoolIDs["two"]; ok {
		t.Fatal("registration survived destruction")
	}
}
func TestConflictingImportDoesNotBlockOtherPools(t *testing.T) {
	fs := setup(t)
	ok(t, os.WriteFile(filepath.Join(fs.base, "one/data/user"), []byte("old file"), 0600))
	if err := fs.RefreshHomes(); err == nil {
		t.Fatal("conflicting import was ignored")
	}
	if fs.store.Snapshot().HasHome("one", "bob") || !fs.store.Snapshot().HasHome("two", "bob") {
		t.Fatal("pool failure was not isolated")
	}
	if _, err := os.Stat(filepath.Join(fs.base, "one/data/system")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("incomplete assignments", err)
	}
}
