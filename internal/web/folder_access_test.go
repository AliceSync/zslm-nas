package web

import (
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestFolderOwnerPreviewAndAtomicRules(t *testing.T) {
	s, ts, b := coreFixture(t)
	change := func(fields map[string]any) {
		t.Helper()
		fields["revision"] = s.store.Snapshot().Revision
		b.call(200, "POST", "/api/policy", fields)
	}
	change(map[string]any{"action": "addGroup", "name": "family"})
	for _, name := range []string{"reader", "writer"} {
		change(map[string]any{"action": "addUser", "name": name, "role": "member", "newPassword": testPW, "groups": []string{"family"}})
	}
	change(map[string]any{"action": "rule", "rule": model.Rule{Subject: "group:family", Path: "/local", Allow: model.Browse | model.Read, Deny: model.Delete}})
	m := makeBrowser(t, ts)
	m.csrf = parse(t, m.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	const p = "/local/handbook"
	const route = "/api/folder-access"
	const read = route + "?path=" + p
	b.call(200, "POST", "/api/files", map[string]string{"action": "mkdir", "path": p})
	m.call(403, "GET", read, nil)
	m.call(403, "POST", route, map[string]any{})
	b.call(400, "GET", route+"?path=/", nil)
	b.call(400, "GET", route+"?path=/local/../etc", nil)
	m.call(403, "PUT", "/api/files?path="+p+"/a", "x")
	data := parse(t, b.call(200, "GET", read, nil))
	req := map[string]any{"path": p, "revision": data["revision"], "etag": data["etag"], "action": "preview", "user": "reader",
		"policy": model.FolderPolicy{Owner: "writer", Isolated: true},
		"rules":  []model.Rule{{Subject: "group:family", Allow: model.All}, {Subject: "user:reader", Deny: model.Write}}}
	view := parse(t, b.call(200, "POST", route, req))
	eff := view["decision"].(map[string]any)
	if eff["effective"] != float64(model.All&^(model.Delete|model.Write)) || eff["denied"] != float64(model.Delete|model.Write) {
		t.Fatal(eff)
	}
	if s.store.Snapshot().Folder(p).Owner != "" || s.store.Snapshot().Can("reader", p, model.Create) {
		t.Fatal("preview published")
	}
	req["action"] = "save"
	b.call(200, "POST", route, req)
	b.call(409, "POST", route, req)
	if s.store.Snapshot().Folder(p+"/sub").Owner != "writer" || !s.store.Snapshot().Pinned(p) {
		t.Fatal("missing inherited owner")
	}
	if !s.store.Snapshot().Can("writer", p, model.Write) || s.store.Snapshot().Can("writer", p, model.Delete) {
		t.Fatal("owner rights escaped deny")
	}
	if s.store.Snapshot().Can("writer", "/local/user/reader", model.Browse) {
		t.Fatal("private boundary bypass")
	}
	if !strings.Contains(string(b.call(200, "GET", "/api/stat?view=admin&path="+p, nil)), `"owner":"writer"`) {
		t.Fatal("missing owner")
	}
	if strings.Contains(string(m.call(200, "GET", "/api/stat?path="+p, nil)), `"owner"`) {
		t.Fatal("leaked private ownership")
	}
	m.call(200, "PUT", "/api/files?path="+p+"/a", "x")
	m.call(403, "POST", "/api/files", map[string]string{"action": "trash", "path": p + "/a"})
	b.call(409, "POST", "/api/files", map[string]string{"action": "move", "path": p, "to": p + "2"})
	b.call(400, "GET", read+"/a", nil)
	// ETag and revision independently protect the object and the policy.
	req["revision"] = s.store.Snapshot().Revision
	b.call(409, "POST", route, req)
	fresh := parse(t, b.call(200, "GET", read, nil))
	req["etag"] = fresh["etag"]
	req["rules"] = []model.Rule{{Subject: "*", Path: "/local/user/reader", Allow: model.All}}
	b.call(400, "POST", route, req)
	req["rules"] = []model.Rule{{Subject: "*", Allow: model.Read}, {Subject: "*", Allow: model.Write}}
	b.call(400, "POST", route, req)
	req["rules"] = []model.Rule{}
	req["policy"] = model.FolderPolicy{Owner: "unknown"}
	b.call(400, "POST", route, req)
	req["policy"] = model.FolderPolicy{Isolated: true}
	b.call(200, "POST", route, req)
	m.call(403, "GET", "/api/content?path="+p+"/a", nil)
	req["revision"] = s.store.Snapshot().Revision
	req["policy"] = model.FolderPolicy{}
	b.call(200, "POST", route, req)
	if s.store.Snapshot().Pinned(p) {
		t.Fatal("removed rules still pin folder")
	}
	m.call(200, "GET", "/api/content?path="+p+"/a", nil)
	home := parse(t, b.call(200, "GET", route+"?path=/local/user/reader", nil))
	req["path"], req["revision"], req["etag"] = "/local/user/reader", home["revision"], home["etag"]
	req["policy"] = model.FolderPolicy{Owner: "writer"}
	b.call(400, "POST", route, req)
}
