//go:build nasprototype

package web

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestScheduledAppRespectsAccountAndACL(t *testing.T) {
	s, ts, b := fixture(t, true)
	member := makeBrowser(t, ts)
	change := func(a map[string]any) {
		a["revision"] = s.store.Snapshot().Revision

		b.call(200, "POST", "/api/policy", a)
	}
	change(map[string]any{"action": "addUser", "name": "run", "role": "member", "newPassword": testPW})
	change(map[string]any{"action": "rule", "rule": model.Rule{Path: "/local", Subject: "user:run", Allow: model.Browse}})
	b.call(200, "PUT", "/api/files?path=/local/visible.txt", "one")
	b.call(200, "PUT", "/api/files?path=/local/other.txt", "private")
	change(map[string]any{"action": "rule", "rule": model.Rule{Path: "/local/other.txt", Subject: "user:run", Deny: model.Browse}})
	member.csrf = parse(t, member.call(200, "POST", "/api/login", credential{User: "run", Password: testPW}))["csrf"].(string)
	const id = "gn-watch"
	info := func(b *browser) storeInfo {
		var x storeInfo
		if err := json.Unmarshal(b.call(200, "GET", "/api/store", nil), &x); err != nil {
			t.Fatal(err)
		}
		return x
	}
	var digest string
	for _, p := range info(b).Apps {
		if p.ID == id {
			digest = p.Digest
		}
	}
	edit := storeChange{ID: id, Digest: digest, Action: "install", Grant: model.AppGrant{Private: "write"}}
	b.call(200, "POST", "/api/store", edit)
	edit.Action = "grant"
	edit.Revision = info(b).Revision
	edit.Grant = model.AppGrant{Private: "write", RunAs: "tester", Every: 60, Source: "/local", Users: []string{"tester"}}
	b.call(400, "POST", "/api/store", edit)
	edit.Grant = model.AppGrant{Private: "write", RunAs: "run", Every: 1, Source: "/local", Users: []string{"run"}}
	b.call(400, "POST", "/api/store", edit)
	edit.Grant.Every = 15
	b.call(200, "POST", "/api/store", edit)
	edit.Action = "start"
	b.call(200, "POST", "/api/store", edit)
	member.call(403, "POST", "/api/apps", appAction{Action: "tick", ID: id, Digest: digest})
	now := time.Now().UTC()
	s.extra.(*labComponent).runDue(t.Context(), now)
	run := info(b).Schedules[id]
	if run.Result != "ok" || !run.Next.Equal(now.Add(15*time.Minute)) {
		t.Fatal(run)
	}
	if len(info(member).Schedules) != 0 {
		t.Fatal("administrator job history exposed")
	}
	req := appAction{Action: "open", ID: id, Digest: digest}
	rows := func() []any { return parse(t, member.call(200, "POST", "/api/apps", req))["rows"].([]any) }
	history := rows()
	if len(history) != 1 || !strings.Contains(history[0].(map[string]any)["body"].(string), "1 个文件 · 1 个子目录 · 3 字节") {
		t.Fatal(history)
	}
	if parse(t, b.call(200, "POST", "/api/apps", req))["rows"] != nil {
		t.Fatal("history leaked")
	}
	s.extra.(*labComponent).runDue(t.Context(), now.Add(14*time.Minute))
	if len(rows()) != 1 {
		t.Fatal("early repeat")
	}
	var j appSchedules
	if err := j.init(s.dir); err != nil || j.status(id, s.store.Snapshot().Apps[id]).Result != "ok" {
		t.Fatal("job lost on restart", err)
	}
	edit.Action = "tick"
	b.call(200, "POST", "/api/store", edit)
	if len(rows()) != 2 {
		t.Fatal("manual run")
	}
	change(map[string]any{"action": "rule", "rule": model.Rule{Path: "/local", Subject: "user:run", Deny: model.Browse}})
	s.extra.(*labComponent).runDue(t.Context(), now.Add(time.Hour))
	if info(b).Schedules[id].Result != "error" || len(rows()) != 2 {
		t.Fatal("ignored revoked access")
	}
	change(map[string]any{"action": "updateUser", "name": "run", "role": "member", "disabled": true})
	if s.store.Snapshot().Apps[id].Every != 0 {
		t.Fatal("disabled user retained automatic grant")
	}
	b.call(403, "POST", "/api/store", edit)
}
