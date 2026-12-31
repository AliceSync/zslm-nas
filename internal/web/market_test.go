//go:build nasprototype

package web

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/market"
	"github.com/AliceSync/zslm-nas/internal/model"
)

func init() { fixtureComponent = startLab }

func TestManagedEnrollmentStoreAndGrants(t *testing.T) {
	s, ts, b := fixture(t, false)
	s.managed = true
	req := credential{User: "tester", Password: testPW, SystemPassword: "short"}
	b.call(400, "POST", "/api/setup", req)
	req.SystemPassword = ""
	data := parse(t, b.call(200, "POST", "/api/setup", req))
	b.csrf = data["csrf"].(string)
	if data["ssh"] != "tester" || data["systemError"] != nil {
		t.Fatal("system credential not set")
	}
	if !parse(t, b.call(200, "GET", "/api/system?view=identity", nil))["activated"].(bool) {
		t.Fatal("not activated")
	}
	b.call(403, "POST", "/api/console", map[string]string{"kind": "ssh", "name": "another"})
	b.call(400, "POST", "/api/host", map[string]any{"request": map[string]any{"op": "market", "market": map[string]string{"action": "list"}}})
	b.call(403, "POST", "/api/host", map[string]any{"request": map[string]any{"op": "appliance", "system": map[string]string{"action": "check"}}})
	b.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "read", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	other := makeBrowser(t, ts)
	other.csrf = parse(t, other.call(200, "POST", "/api/login", credential{User: "read", Password: testPW}))["csrf"].(string)
	for _, p := range []string{"system", "system?view=packages", "policy", "media", "host?op=inventory", "downloads"} {
		other.call(403, "GET", "/api/"+p, nil)
	}
	other.call(200, "GET", "/api/plugins", nil)
	other.call(404, "GET", "/api/report?id=index", nil)
	other.call(403, "POST", "/api/power", map[string]string{"action": "reboot", "confirm": "REBOOT"})
	b.call(400, "POST", "/api/power", map[string]string{"action": "reboot", "confirm": "POWEROFF"})
	b.call(403, "POST", "/api/host", map[string]any{"request": map[string]string{"op": "power", "action": "reboot", "confirm": "REBOOT"}})
	s.writeGate.RLock()
	b.call(400, "POST", "/api/power", map[string]string{"action": "reboot", "confirm": "REBOOT"})
	s.writeGate.RUnlock()
	other.call(403, "POST", "/api/store", storeChange{Action: "install"})
	inventory := parse(t, b.call(200, "GET", "/api/system?view=packages", nil))
	if inventory["kernel"] == nil || inventory["items"] == nil || inventory["settings"] != nil {
		t.Fatal("unexpected inventory fields")
	}
	b.call(200, "POST", "/api/system", map[string]string{"action": "check"})
	overview := parse(t, b.call(200, "GET", "/api/overview", nil))
	if len(overview["alerts"].([]any)) == 0 {
		t.Fatal("missing update notice")
	}
	if _, ok := parse(t, other.call(200, "GET", "/api/overview", nil))["alerts"]; ok {
		t.Fatal("published admin notices to member")
	}
	list := func(b *browser) storeInfo {
		var st storeInfo
		if e := json.Unmarshal(b.call(200, "GET", "/api/store", nil), &st); e != nil {
			t.Fatal(e)
		}
		return st
	}
	var digest string
	for _, p := range list(b).Apps {
		if p.ID == "gn-notes" {
			digest = p.Digest
		}
	}
	id := "gn-notes"
	change := storeChange{Action: "install", ID: id, Digest: digest, Grant: model.AppGrant{Private: "write"}}
	b.call(200, "POST", "/api/store", change)
	act := appAction{ID: id, Digest: digest, Action: "open"}
	b.call(400, "POST", "/api/apps", act)
	change.Action = "start"
	b.call(200, "POST", "/api/store", change)
	act.Action = "add"
	act.Input = "private entry"
	out := parse(t, b.call(200, "POST", "/api/apps", act))
	item := out["rows"].([]any)[0].(map[string]any)["id"].(string)
	other.call(403, "POST", "/api/apps", act)
	if len(list(other).Apps) != 0 {
		t.Fatal("ungranted applications visible")
	}
	change.Action = "grant"
	change.Revision = list(b).Revision
	change.Grant = model.AppGrant{Private: "write", Users: []string{"read"}, Output: "/local", Read: true, Source: "/local"}
	b.call(400, "POST", "/api/store", change)
	change.Grant.Read = false
	change.Grant.Source = ""
	b.call(200, "POST", "/api/store", change)
	b.call(409, "POST", "/api/store", change)
	if info := list(other); len(info.Apps) != 1 || info.Grants[id].Output != "" || info.Grants[id].Users != nil {
		t.Fatal("excess disclosure", info)
	}
	act.Action = "open"
	if v := parse(t, other.call(200, "POST", "/api/apps", act)); v["rows"] != nil {
		t.Fatal("leaked private note")
	}
	act.Action = "export"
	act.Item = item
	act.Output = "/local/entry.txt"
	other.call(400, "POST", "/api/apps", act)
	b.call(200, "POST", "/api/apps", act)
	b.call(409, "POST", "/api/apps", act)
	if raw := b.call(200, "GET", "/api/content?path=/local/entry.txt", nil); string(raw) != "private entry\n" {
		t.Fatal("wrong export")
	}
	act.Output = "/local/entry.html"
	b.call(400, "POST", "/api/apps", act)
	records := func(w *browser) []market.Personal {
		var resp struct{ Entries []market.Personal }
		if e := json.Unmarshal(w.call(200, "GET", "/api/app-data", nil), &resp); e != nil {
			t.Fatal(e)
		}
		return resp.Entries
	}
	if len(records(other)) != 0 {
		t.Fatal("private state visible")
	}
	act = appAction{ID: id, Digest: digest, Action: "add", Input: "member private data"}
	other.call(200, "POST", "/api/apps", act)
	if len(records(b)) != 1 || len(records(other)) != 1 {
		t.Fatal("expected own record")
	}
	record := records(b)[0]
	personal := map[string]string{"action": "exportData", "id": id, "revision": record.Revision}
	exported := parse(t, b.call(200, "POST", "/api/app-data", personal))
	buf, e := base64.StdEncoding.DecodeString(exported["data"].(string))
	if e != nil || !strings.Contains(string(buf), "private entry") || strings.Contains(string(buf), "member private") {
		t.Fatal("bad backup")
	}
	other.call(400, "POST", "/api/app-data", personal)
	personal["action"] = "clearData"
	personal["confirm"] = "ERASE " + id
	personal["user"] = "read"
	b.call(400, "POST", "/api/app-data", personal)
	delete(personal, "user")
	act.Input = "edit after view"
	b.call(200, "POST", "/api/apps", act)
	b.call(400, "POST", "/api/app-data", personal)
	personal["revision"] = records(b)[0].Revision
	personal["confirm"] = ""
	b.call(403, "POST", "/api/app-data", personal)
	personal["confirm"] = "ERASE " + id
	other.call(400, "POST", "/api/app-data", personal)
	change.Action = "uninstall"
	change.Confirm = "REMOVE " + id
	b.call(200, "POST", "/api/store", change)
	if _, ok := s.store.Snapshot().Apps[id]; ok {
		t.Fatal("dangling grant")
	}
	b.call(200, "POST", "/api/app-data", personal)
	if len(records(b)) != 0 || len(records(other)) != 1 {
		t.Fatal("clear after uninstall crossed users")
	}
	b.call(400, "POST", "/api/app-data", personal)
	if string(b.call(200, "GET", "/api/content?path=/local/entry.txt", nil)) != "private entry\n" {
		t.Fatal("exported file removed")
	}
	other.call(403, "POST", "/api/apps", act)
}
