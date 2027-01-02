package host

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

func TestAppStoragePinsRegistration(t *testing.T) {
	v := Volume{Name: "disk1", Stage: "ready", Mounted: true, Level: "single", FSID: "stable", Created: time.Now()}
	vs := []Volume{v}
	in := Request{Op: "app-storage", Token: appChoice(placement{}, vs).Token, Name: v.Name}
	loc, e := chooseLocation(placement{}, vs, in)
	if e != nil || !loc.valid() || loc.Default.Pool != "disk1" || !locationReady(loc.Default, vs) {
		t.Fatal(loc, e)
	}
	if _, e = chooseLocation(loc, vs, in); e == nil {
		t.Fatal("stale default accepted")
	}
	vs[0].DisplayName = "相片"
	if !locationReady(loc.Default, vs) {
		t.Fatal("lost pin on rename")
	}
	for _, change := range []func(*Volume){
		func(v *Volume) { v.Mounted = false }, func(v *Volume) { v.IdentityIssue = "mismatch" },
		func(v *Volume) { v.Stage = "offline" }, func(v *Volume) { v.Protection = "fault" },
		func(v *Volume) { v.Created = v.Created.Add(time.Second) }, func(v *Volume) { v.FSID = "new" },
	} {
		vs[0] = v
		change(&vs[0])
		if appChoice(loc, vs).Available {
			t.Fatalf("accepted offline or replaced pool %+v", vs)
		}
		if _, e := chooseLocation(placement{}, vs, in); e == nil {
			t.Fatal("stale pool selection")
		}
	}
	m := &Machine{db: t.TempDir(), volumes: t.TempDir()}
	if e := secure.Save(filepath.Join(m.db, appSettingFile), loc); e != nil {
		t.Fatal(e)
	}
	if _, e := m.DefaultLocation("pocket-notes"); e == nil {
		t.Fatal("silent fallback to system disk")
	}
	if e := m.appStorageDependency(t.Context(), v.Name, true); e == nil {
		t.Fatal("allowed destruction of default")
	}
	if e := m.appStorageDependency(t.Context(), v.Name, false); e != nil {
		t.Fatal(e)
	}
	if e := m.setAppStorage(Request{Name: "", Token: appChoice(loc, nil).Token}); e != nil {
		t.Fatal(e)
	}
	if l, e := m.DefaultLocation("pocket-notes"); e != errNoAppPool || l != (shop.Location{}) {
		t.Fatalf("unset policy must not use system disk %v %v", l, e)
	}
	if e := secure.Save(filepath.Join(m.db, appSettingFile), placement{Default: shop.Location{Pool: "disk1"}}); e != nil {
		t.Fatal(e)
	}
	if _, e := m.DefaultLocation("pocket-notes"); e == nil {
		t.Fatal("corrupt placement treated as default")
	}
}
func TestAppPrivateDirectory(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	dir, e := privatePoolDir(root, true, "app-config", "lab")
	if e != nil || dir != filepath.Join(root, "app-config", "lab") {
		t.Fatal(e, dir)
	}
	if _, e := privatePoolDir(root, true, "../tmp"); e == nil {
		t.Fatal("parent traversal")
	}
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := privatePoolDir(root, false, "app-config", "lab"); e == nil {
		t.Fatal("public folder")
	}
	other := t.TempDir()
	if e := os.Symlink(other, filepath.Join(root, "autotask")); e != nil {
		t.Fatal(e)
	}
	if _, e := privatePoolDir(root, true, "autotask", "data"); e == nil || !empty(other) {
		t.Fatal("followed a link")
	}
}

func TestDedicatedPlacements(t *testing.T) {
	first := Volume{Name: "lake", Mounted: true, Stage: "ready", FSID: "a"}
	other := Volume{Name: "blue", Mounted: true, Stage: "ready", FSID: "b"}
	list := []Volume{first, other}
	var p placement
	save := func(scope, pool string) {
		t.Helper()
		prev := p
		revision := appChoice(p, list).Token
		v, e := chooseLocation(p, list, Request{Name: pool, Action: scope, Token: revision})
		if e != nil || appChoice(prev, list).Token != revision || appChoice(v, list).Token == revision {
			t.Fatal("immutable revision", scope, e)
		}
		p = v
	}
	save("", "lake")
	for _, key := range []string{scopeVM, scopeDocker, scopeTask, scopeTools, "app:pocket-notes"} {
		if p.target(key).Pool != "lake" {
			t.Fatal("not inherited", key)
		}
		save(key, "blue")
		if p.target(key).Pool != "blue" || p.Default.Pool != "lake" {
			t.Fatal("override", key)
		}
		if locationReady(p.target(key), list[:1]) {
			t.Fatal("fell back to global", key)
		}
		save(key, "")
	}
	for _, r := range []Request{{Action: "app:../test", Name: "blue"}, {Action: "addon:unknown", Name: "lake"}, {Action: "vm", Name: "local"}, {Action: "vm", Name: "unregistered"}} {
		r.Token = appChoice(p, list).Token
		if _, err := chooseLocation(p, list, r); err == nil {
			t.Fatal("accepted", r)
		}
	}
	save(scopeDocker, "blue")
	save("", "")
	if p.target(scopeVM).Pool != "" || p.target(scopeDocker).Pool != "blue" {
		t.Fatal("wrong fallback", p)
	}
	m := &Machine{db: t.TempDir()}
	if e := secure.Save(filepath.Join(m.db, appSettingFile), p); e != nil {
		t.Fatal(e)
	}
	if m.appStorageDependency(t.Context(), "blue", true) == nil {
		t.Fatal("lost override on retirement")
	}
	if m.inheritDisks(&VM{Disks: []VMDisk{{Size: 4}}}) == nil || m.inheritDisks(&VM{Disks: []VMDisk{{Pool: "local", Size: 4}}}) == nil {
		t.Fatal("accepted local placement")
	}
}

// A full policy must still allow edits and removal. A failed addition must
// preserve every existing pool pin, even for apps not yet installed.
func TestFullPlacementRegistry(t *testing.T) {
	vs := []Volume{
		{Name: "lake", Mounted: true, Stage: "ready", FSID: "one"},
		{Name: "stone", Mounted: true, Stage: "ready", FSID: "two"},
	}
	base := shop.Location{Pool: vs[0].Name, Registration: vs[0].RegistrationID()}
	other := shop.Location{Pool: vs[1].Name, Registration: vs[1].RegistrationID()}
	p := placement{Default: base, Overrides: make(map[string]shop.Location)}
	for n := range 256 {
		p.Overrides[fmt.Sprintf("app:album-%d", n)] = other
	}
	db := t.TempDir()
	if e := secure.Save(filepath.Join(db, appSettingFile), p); e != nil {
		t.Fatal(e)
	}
	reloaded, e := (&Machine{db: db}).storedLocation()
	token := appChoice(p, vs).Token
	if e != nil || token != appChoice(reloaded, vs).Token {
		t.Fatal("lost choices across restart", e)
	}
	add := Request{Token: token, Action: scopeDocker, Name: other.Pool}
	if _, e := chooseLocation(reloaded, vs, add); e == nil || appChoice(reloaded, vs).Token != token {
		t.Fatal("overflow added or evicted a choice")
	}
	key := "app:album-255"
	changed, e := chooseLocation(reloaded, vs, Request{Token: token, Action: key, Name: base.Pool})
	if e != nil || changed.Overrides[key] != base || reloaded.Overrides[key] != other {
		t.Fatal("could not edit the last choice at capacity", e)
	}
	changed, e = chooseLocation(changed, vs, Request{Token: appChoice(changed, vs).Token, Action: key})
	if e != nil || len(changed.Overrides) != 255 || changed.target(key) != base {
		t.Fatal("could not resume inheritance", e)
	}
	if _, e := chooseLocation(changed, vs, add); e == nil {
		t.Fatal("accepted stale form after removal")
	}
	add.Token = appChoice(changed, vs).Token
	updated, e := chooseLocation(changed, vs, add)
	if e != nil || len(updated.Overrides) != 256 || updated.target(scopeDocker) != other || updated.target(key) != base {
		t.Fatal("could not reuse freed slot", e)
	}
	for n := range 255 {
		if updated.target(fmt.Sprintf("app:album-%d", n)) != other {
			t.Fatalf("unexpected policy change for album-%d", n)
		}
	}
}

func TestNewVMAllocationRevision(t *testing.T) {
	m := &Machine{db: t.TempDir(), volumes: t.TempDir()}
	form := VM{Allocation: appChoice(placement{}, nil).Token, Disks: []VMDisk{{Pool: "ocean", Size: 4}}}
	clean := form
	if e := m.inheritDisks(&clean); e != nil || clean.Allocation != "" {
		t.Fatal("valid revision was not consumed", e)
	}
	p := placement{Default: shop.Location{Pool: "ocean", Registration: secure.Random(32)}}
	if e := secure.Save(filepath.Join(m.db, appSettingFile), p); e != nil {
		t.Fatal(e)
	}
	if m.inheritDisks(&form) == nil {
		t.Fatal("old placement accepted")
	}
}

func TestPoolSystemDir(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0711); e != nil {
		t.Fatal(e)
	}
	for _, scope := range []string{"apps", "addons", "docker"} {
		d, e := systemDir(root, true, scope, "demo")
		if e != nil || d != filepath.Join(root, "system", scope, "demo") {
			t.Fatal(d, e)
		}
	}
	if e := os.Symlink(t.TempDir(), filepath.Join(root, "system", "other")); e != nil {
		t.Fatal(e)
	}
	if _, e := systemDir(root, true, "other", "demo"); e == nil {
		t.Fatal("escaped")
	}
	if e := os.Chmod(filepath.Join(root, "system"), 0777); e != nil {
		t.Fatal(e)
	}
	if _, e := systemDir(root, false, "apps", "demo"); e == nil {
		t.Fatal("unprotected")
	}
}
