package market

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/gnapp"
)

func TestAppLocationAndPrivatePermissions(t *testing.T) {
	root := t.TempDir()
	pool := t.TempDir()
	online := true
	engine := func() *Manager {
		return New(root+"/apps", true).WithVolumes(func(name string) (*os.File, error) {
			if name != "storage" || !online {
				return nil, errPolicy
			}
			return openDir(pool)
		})
	}
	m := engine()
	call := func(r Request, ok bool) Reply {
		t.Helper()
		res, err := m.Do(t.Context(), r)
		if ok != (err == nil) {
			t.Fatalf("%s expected success=%v, got %v", r.Action, ok, err)
		}
		return res
	}
	var item Listing
	for _, p := range call(Request{Action: "list"}, true).Apps {
		if p.ID == "gn-notes" {
			item = p
		}
	}
	r := Request{Action: "install", ID: item.ID, Digest: item.Digest}
	call(r, true)
	cfg, err := m.dirFor(r.ID, Location{}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.Close()
	key := stateID(r.ID, "rin")
	if err := cfg.save(key, []byte("private setting")); err != nil {
		t.Fatal(err)
	}
	r.Action = "start"
	call(r, true)
	run := Request{Action: "call", ID: r.ID, Digest: r.Digest, Private: "none", Generation: "one", Call: &gnapp.Request{App: r.ID, User: "rin", Action: "add", Input: "private note"}}
	call(run, false)
	run.Private = "read"
	call(run, false)
	run.Private = "write"
	call(run, true)
	run.Call.Config = []byte("inject config")
	call(run, false)
	run.Call.Config = nil
	run.Call.Action = "open"
	run.Private = "none"
	if len(call(run, true).Page.Rows) != 0 {
		t.Fatal("private data disclosed")
	}
	run.Private = "read"
	if len(call(run, true).Page.Rows) != 1 {
		t.Fatal("failed to read data")
	}
	move := Request{Action: "move-data", ID: r.ID, Digest: r.Digest, Location: Location{Volume: "storage", Folder: "notes"}}
	call(move, false)
	r.Action = "stop"
	call(r, true)
	for _, loc := range []Location{{Volume: ".."}, {Volume: "unknown"}, {Folder: "../../escape"}, {Volume: "storage", Generation: "not-current"}} {
		bad := move
		bad.Location = loc
		call(bad, false)
	}
	out := t.TempDir()
	link := filepath.Join(pool, "app-data")
	if err = os.Symlink(out, link); err != nil {
		t.Fatal(err)
	}
	call(move, false)
	if files, _ := os.ReadDir(out); len(files) != 0 {
		t.Fatal("symlink followed")
	}
	if err = os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(link, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(out, filepath.Join(link, item.ID)); err != nil {
		t.Fatal(err)
	}
	call(move, false)
	if err = os.Remove(filepath.Join(link, item.ID)); err != nil {
		t.Fatal(err)
	}
	r.Action = "start"
	call(r, true)
	if len(call(run, true).Page.Rows) != 1 {
		t.Fatal("source disappeared on failure")
	}
	r.Action = "stop"
	call(r, true)
	call(move, true)
	m = engine()
	if ok, err := m.UsesVolume("storage"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	call(move, false)
	if data, err := cfg.load(key); err != nil || string(data) != "private setting" {
		t.Fatal("configuration moved with data")
	}
	r.Action = "start"
	call(r, true)
	if len(call(run, true).Page.Rows) != 1 {
		t.Fatal("migrated data not found")
	}
	run.Call.User = "miku"
	if len(call(run, true).Page.Rows) != 0 {
		t.Fatal("cross-user disclosure after move")
	}
	run.Call.User = "rin"
	online = false
	call(run, false)
	online = true
	if v := call(Request{Action: "personal", User: "rin"}, true); len(v.Personal) != 1 {
		t.Fatal("cannot manage private data after move")
	}
	current := call(Request{Action: "list"}, true)
	for _, listing := range current.Apps {
		if listing.ID == item.ID {
			item = listing
		}
	}
	back := Request{Action: "return-data", ID: r.ID, Location: Location{Generation: item.Location.Generation}}
	call(back, false)
	if len(current.Retained) != 0 {
		t.Fatal("live application treated as orphaned")
	}
	call(Request{Action: "uninstall", ID: r.ID, Digest: r.Digest, Confirm: "REMOVE " + r.ID}, true)
	kept := call(Request{Action: "list"}, true).Retained
	if len(kept) != 1 || kept[0].ID != r.ID || kept[0].Location != item.Location {
		t.Fatal(kept)
	}
	for _, l := range []Location{{}, {Volume: "storage", Generation: item.Location.Generation}, {Generation: item.Location.Generation, Folder: "another"}} {
		bad := back
		bad.Location = l
		call(bad, false)
	}
	online = false
	call(back, false)
	online = true
	if v := call(back, true); len(v.Retained) != 0 {
		t.Fatal("stale retained entry")
	}
	call(back, false)
	if used, err := m.UsesVolume("storage"); used || err != nil {
		t.Fatal("old volume still pinned", err)
	}
	if v := call(Request{Action: "personal", User: "rin"}, true); len(v.Personal) != 1 {
		t.Fatal("data missing after repatriation")
	}
}

func TestMoveErrorLeavesOnlyOriginalRecords(t *testing.T) {
	newDir := func() pinned {
		p, err := openDir(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		return pinned{p}
	}
	src, dst := newDir(), newDir()
	first, second := stateID("gn-notes", "rin"), stateID("gn-notes", "miku")
	if err := src.save(first, []byte("keep this record")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src.path(first), src.path(second)); err != nil {
		t.Fatal(err)
	}
	if err := stageRecords(t.Context(), src, dst, []string{first, second}); err == nil {
		t.Fatal("linked state accepted")
	}
	if records, err := os.ReadDir(dst.path(".")); err != nil || len(records) > 0 {
		t.Fatalf("partial records remained: %v, %v", records, err)
	}
	if data, err := src.load(first); err != nil || string(data) != "keep this record" {
		t.Fatal("source changed")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := stageRecords(cancelled, src, newDir(), nil); err != context.Canceled {
		t.Fatal(err)
	}
	occupied := newDir()
	if err := occupied.save(first, []byte("foreign")); err != nil {
		t.Fatal(err)
	}
	if err := stageRecords(t.Context(), src, occupied, []string{first}); err == nil {
		t.Fatal("existing generation overwritten")
	}
	if data, err := occupied.load(first); err != nil || string(data) != "foreign" {
		t.Fatal("unexpected destination edit")
	}
}
