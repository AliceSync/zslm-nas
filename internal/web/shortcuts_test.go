package web

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestShortcutScopeAndConcurrency(t *testing.T) {
	s, server, admin := fixture(t, true)
	path := "/api/shortcuts"
	read := func(body []byte) layout {
		t.Helper()
		var cfg layout
		if e := json.Unmarshal(body, &cfg); e != nil || cfg.Token == "" || cfg.Dock == nil || cfg.Desktop == nil {
			t.Fatalf("invalid layout %v", e)
		}
		return cfg
	}
	get := func(b *browser) layout { return read(b.call(200, "GET", path, nil)) }
	post := func(b *browser, code int, token, place, action string, v shortcut, i int) []byte {
		t.Helper()
		return b.call(code, "POST", path, shortcutChange{token, place, action, v, i})
	}
	policy := func(in map[string]any) {
		in["revision"] = s.store.Snapshot().Revision
		admin.call(200, "POST", "/api/policy", in)
	}
	policy(map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW})
	other := makeBrowser(t, server)
	other.call(401, "GET", path, nil)
	other.csrf = parse(t, other.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	a, b := get(admin), get(other)
	if a.Token == b.Token || !slices.Equal(b.Dock, defaults(false).Dock) || !slices.Equal(a.Desktop, defaults(true).Desktop) {
		t.Fatal("bad defaults")
	}
	trash := shortcut{App: "trash"}
	other.call(403, "POST", path, shortcutChange{Token: b.Token, Place: "dock", Action: "add", Item: trash}, "X-CSRF-Token", "bad")
	post(other, 409, a.Token, "dock", "add", trash, 0)
	for _, v := range []shortcut{{"adminfiles", "/local/user/reader"}, {"files", "/local/user/tester"}, {"files", "/local/user/reader/.."}, {"files", "/"}, {"files", "/local/user/reader/unknown"}, {"events", "/local/user/reader"}, {"vm", ""}, {"vnc", ""}, {"downloads", ""}, {"terminal", ""}, {"javascript:foo", ""}} {
		post(other, 403, b.Token, "dock", "add", v, 0)
	}
	post(admin, 403, a.Token, "desktop", "add", shortcut{"files", "/local/user/reader"}, 0)
	aa := read(post(admin, 200, a.Token, "desktop", "add", shortcut{"adminfiles", "/local/user/reader"}, 0))
	if aa.Desktop[len(aa.Desktop)-1].Path != "/local/user/reader" {
		t.Fatal("admin path missing")
	}
	bb := read(post(other, 200, b.Token, "dock", "add", trash, 0))
	post(other, 409, b.Token, "desktop", "remove", trash, 0)
	post(other, 409, bb.Token, "dock", "add", trash, 0)
	post(other, 400, bb.Token, "dock", "move", trash, -1)
	bb = read(post(other, 200, bb.Token, "dock", "move", trash, 0))
	bb = read(post(other, 200, bb.Token, "desktop", "remove", trash, 0))
	if bb.Dock[0] != trash || slices.Contains(bb.Desktop, trash) || !slices.Contains(get(admin).Desktop, trash) {
		t.Fatal("place or account scope confused")
	}
	target := shortcut{"files", "/local/user/reader/私有资料"}
	other.call(200, "POST", "/api/files", map[string]string{"action": "mkdir", "path": target.Path})
	other.call(200, "PUT", "/api/files?path=/local/user/reader/data", "text")
	post(other, 403, bb.Token, "desktop", "add", shortcut{"files", "/local/user/reader/data"}, 0)
	bb = read(post(other, 200, bb.Token, "desktop", "add", target, 0))
	if !slices.Contains(bb.Desktop, target) || slices.Contains(bb.Dock, target) {
		t.Fatal(bb)
	}
	s.shortcuts.Delete("reader")
	bb = get(other)
	if !slices.Contains(bb.Desktop, target) || bb.Dock[0] != trash {
		t.Fatal("lost layout after reload")
	}
	if info, e := os.Stat(filepath.Join(s.dir, "shortcuts", "reader.json")); e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("config protection", e)
	}
	deny := model.Rule{Path: target.Path, Subject: "user:reader", Deny: model.Browse}
	policy(map[string]any{"action": "rule", "rule": deny})
	if tag := parse(t, other.call(200, "GET", "/api/overview", nil))["shortcutTag"]; tag == nil || tag == bb.Token {
		t.Fatal("revoked pin left visible")
	}
	if data := other.call(200, "GET", path, nil); bytes.Contains(data, []byte("私有资料")) {
		t.Fatal("revoked directory leaked")
	}
	policy(map[string]any{"action": "removeRule", "rule": deny})
	bb = get(other)
	e := parse(t, other.call(200, "GET", "/api/stat?path="+target.Path, nil))["etag"]
	other.call(200, "POST", "/api/files", map[string]any{"action": "move", "path": target.Path, "to": "/local/user/reader/moved", "etag": e})
	if tag := parse(t, other.call(200, "GET", "/api/overview", nil))["shortcutTag"]; tag == nil || tag == bb.Token {
		t.Fatal("missing move invalidation")
	}
	bb = get(other)
	if slices.Contains(bb.Desktop, target) {
		t.Fatal("stale path")
	}
	bb = read(post(other, 200, bb.Token, "desktop", "reset", shortcut{}, 0))
	if bb.Dock[0] != trash || !slices.Contains(bb.Desktop, trash) {
		t.Fatal("reset affected both surfaces")
	}
}
