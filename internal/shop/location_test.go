package shop

import (
	"os"
	"path/filepath"
	"testing"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type testPlacement struct {
	next, online Location
	root         string
}

func (w *testPlacement) DefaultLocation(string) (Location, error) {
	if w.next != w.online && w.next != (Location{}) {
		return Location{}, ErrOffline
	}
	return w.next, nil
}
func (w *testPlacement) ConfigBase(loc Location, id string, create bool) (string, error) {
	if loc != w.online || loc.Pool == "" {
		return "", ErrOffline
	}
	dir := filepath.Join(w.root, id)
	if create {
		if e := os.MkdirAll(dir, 0700); e != nil {
			return "", e
		}
	}
	return dir, nil
}
func TestDataPlacementSurvivesUpgradeAndStopsOnLostPool(t *testing.T) {
	f := newFixture(t)
	disk := Location{"one", secure.Random(32)}
	w := &testPlacement{disk, disk, t.TempDir()}
	f.m.placement = w
	f.must(Command{Op: "trust", Key: f.publisher}, nil)
	plan := f.prepare(f.bundle())
	w.next = Location{}
	f.failOp(plan, nil)
	w.next = disk
	f.must(f.prepare(f.bundle()), nil)
	b := f.status.Packages[0]
	if b.Location != disk {
		t.Fatal(b.Location)
	}
	checkBlock := func(retire, want bool) {
		t.Helper()
		id, err := f.m.PoolUser(disk.Pool, retire)
		if err != nil || (id != "") != want || (want && id != f.manifest.ID) {
			t.Fatal(id, err, retire, want)
		}
	}
	checkBlock(false, false)
	checkBlock(true, true)
	f.must(Command{Op: "start"}, nil)
	checkBlock(false, true)
	req := Command{Op: "run", Request: &app.Request{Action: "home"}}
	version := f.must(req, nil).Revision
	save := Command{Op: "save", Revision: version, Config: []byte("photo")}
	f.must(save, nil)
	data, e := os.ReadFile(filepath.Join(w.root, f.manifest.ID, b.Data, f.instance))
	if e != nil || string(data) != "photo" {
		t.Fatal("data missing from selected disk", e)
	}
	w.next = Location{}
	f.manifest.Version = "0.9.1"
	f.must(f.prepare(f.bundle()), nil)
	if f.status.Packages[0].Location != disk || f.must(req, nil).Page.Text != "photo" {
		t.Fatal("unrequested migration")
	}
	f.must(Command{Op: "rollback", Accept: true}, nil)
	w.online = Location{disk.Pool, secure.Random(32)}
	f.failOp(req, nil)
	f.failOp(Command{Op: "backup"}, nil)
	f.must(Command{Op: "status"}, nil)
	if f.status.Packages[0].Active || f.status.Packages[0].Warning == "" {
		t.Fatal("substituted data disk")
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(f.m.base), "app-config")); !os.IsNotExist(err) {
		t.Fatal("fallback directory")
	}
	w.online = disk
	if f.must(req, nil).Page.Text != "photo" {
		t.Fatal("rollback did not preserve state")
	}
	f.must(Command{Op: "uninstall"}, nil)
	checkBlock(false, false)
	checkBlock(true, true)
	saved, e := f.m.Locations()
	if e != nil || saved[f.manifest.ID] != disk {
		t.Fatal("lost retention pin")
	}
	f.must(Command{Op: "purge", Accept: true}, nil)
	checkBlock(true, false)
	saved, e = f.m.Locations()
	if e != nil || len(saved) != 0 {
		t.Fatal("stale pin after purge")
	}
}
