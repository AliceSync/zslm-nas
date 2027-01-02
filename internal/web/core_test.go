package web

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func coreFixture(t *testing.T) (*Server, *httptest.Server, *browser) {
	t.Helper()
	return configuredCoreFixture(t, false)
}

func configuredCoreFixture(t *testing.T, managed bool) (*Server, *httptest.Server, *browser) {
	t.Helper()
	dir := t.TempDir()
	volumes := filepath.Join(dir, "mnt")
	if err := os.MkdirAll(filepath.Join(volumes, "local/data"), 0700); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Dir: dir, Managed: managed, Volumes: volumes, Host: host.NewDemo(volumes)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	b := makeBrowser(t, ts)
	b.csrf = parse(t, b.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))["csrf"].(string)
	return s, ts, b
}

func TestPolicyCompactAndPagedRules(t *testing.T) {
	s, ts, b := coreFixture(t)
	b.call(200, "POST", "/api/policy?view=compact", map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	peer := makeBrowser(t, ts)
	peer.csrf = parse(t, peer.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	if err := s.store.Update(func(d *model.State) error {
		d.Groups = []string{"team"}
		for i := 0; i < 4096; i++ {
			pool := "local"
			if i == 4095 {
				pool = "backup"
			}
			d.Rules = append(d.Rules, model.Rule{Subject: "group:team", Path: fmt.Sprintf("/%s/%s/2027/Record-%04d", pool, strings.Repeat("归档", 30), i), Allow: model.Browse})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("/api/policy?view=rules&revision=%d&start=", s.store.Snapshot().Revision)
	for _, q := range []string{"/api/policy?view=compact", "/api/policy?view=subjects", prefix + "0", strings.Replace(prefix, "rules", "homes", 1) + "0"} {
		peer.call(403, "GET", q, nil)
	}
	summary := parse(t, b.call(200, "GET", "/api/policy?view=compact", nil))
	if summary["rules"] != nil || summary["ruleCount"] != float64(4096) || summary["groupRules"].(map[string]any)["group:team"] != float64(4096) {
		t.Fatal("compact policy is not a count-only summary")
	}
	subjects := string(b.call(200, "GET", "/api/policy?view=subjects", nil))
	if strings.Contains(subjects, "Record-") || strings.Contains(subjects, "homes") || !strings.Contains(subjects, "reader") {
		t.Fatal("subject picker fetched unrelated fields")
	}
	check := func(query string, start, size, count, index int) {
		t.Helper()
		body := b.call(200, "GET", prefix+query, nil)
		page := parse(t, body)
		items := page["items"].([]any)
		if len(items) != size || page["total"] != float64(count) || page["start"] != float64(start) || len(body) > 8000 {
			t.Fatalf("page %q: %v, %v, len %d (%d bytes)", query, page["total"], page["start"], len(items), len(body))
		}
		if size > 0 {
			item := items[0].(map[string]any)
			rule := item["rule"].(map[string]any)
			if item["index"] != float64(index) || !strings.HasSuffix(rule["path"].(string), fmt.Sprintf("/Record-%04d", index)) {
				t.Fatal("wrong original row")
			}
		}
	}
	check("0", 0, 16, 4096, 0)
	check("16&q="+url.QueryEscape("组 · team"), 16, 16, 4096, 16)
	check("4096", 4080, 16, 4096, 4080)
	check("16&q=rECORD-4095", 0, 1, 1, 4095)
	check("0&q="+url.QueryEscape("备份盘")+"&pool=backup", 0, 1, 1, 4095)
	check("0&q=no-match", 0, 0, 0, 0)
	for _, q := range []string{"-1", "1", "4097", "0&pool=..", "0&q=%FF"} {
		b.call(400, "GET", prefix+q, nil)
	}
	last := s.store.Snapshot().Rules[4095]
	change := map[string]any{"action": "removeRule", "rule": last, "revision": s.store.Snapshot().Revision}
	b.call(400, "POST", "/api/policy?view=rules", change)
	out := parse(t, b.call(200, "POST", "/api/policy?view=compact", change))
	if out["rules"] != nil || out["ruleCount"] != float64(4095) {
		t.Fatal("write reply sent all paths or wrong count")
	}
	b.call(400, "GET", prefix+"0", nil)
	b.call(400, "POST", "/api/policy?view=compact", change)
}

func TestCoreApplicationBoundary(t *testing.T) {
	s, ts, b := coreFixture(t)
	for _, url := range []string{"/api/apps", "/api/store", "/api/app-data", "/api/downloads"} {
		b.call(404, "GET", url, nil)
		b.call(404, "POST", url, map[string]any{"action": "install"})
	}
	b.call(404, "GET", "/market.js", nil)
	before := s.store.Snapshot().Revision
	b.call(403, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "revision": before, "downloads": true})
	if s.store.Snapshot().Revision != before {
		t.Fatal("stale download grant changed the policy")
	}
	if s.extra != nil {
		t.Fatal("test component enabled in the default configuration")
	}
	b.call(403, "POST", "/api/host", map[string]any{"request": map[string]any{"op": "market"}})
	b.call(400, "POST", "/api/host", map[string]any{"request": map[string]any{"op": "market", "market": map[string]string{"action": "list"}}})
	for _, p := range []string{"queue.json", "app-jobs.json", "mnt/.zslmnas-apps"} {
		if _, err := os.Lstat(filepath.Join(s.dir, p)); !os.IsNotExist(err) {
			t.Errorf("archived state %s created", p)
		}
	}
	for _, name := range []string{"", "..", "<script>", "\rsecret\nnotify", "bad/label", strings.Repeat("文", 25)} {
		b.call(400, "POST", "/api/device", map[string]string{"name": name})
	}
	if got := s.store.Snapshot().DeviceName(); got != "作死Nas" {
		t.Fatal(got)
	}
	const name = "小满的相册 02"
	b.call(200, "POST", "/api/device", map[string]string{"name": name})
	m := makeBrowser(t, ts)
	if parse(t, m.call(200, "GET", "/api/session", nil))["systemName"] != name {
		t.Fatal("login name")
	}
	if a := parse(t, b.call(200, "GET", "/api/overview", nil)); a["host"] != name || a["activity"] == nil {
		t.Fatal("overview", a["host"], a["activity"])
	}
	if a := parse(t, b.call(200, "POST", "/api/account", map[string]string{"action": "prepareMFA"})); a["issuer"] != name || a["qr"] == "" || a["qrSide"].(float64) < 53 {
		t.Fatal("TOTP issuer")
	}
	b.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	m.csrf = parse(t, m.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	m.call(403, "POST", "/api/device", map[string]string{"name": "blocked"})
	if a := parse(t, m.call(200, "GET", "/api/overview", nil)); a["host"] != name || a["activity"] == nil || a["hostname"] != nil || a["history"] != nil {
		t.Fatal("member desktop", a)
	}
	saved, e := model.Open(filepath.Join(s.dir, "policy.json"))
	if e != nil || saved.Snapshot().DeviceName() != name {
		t.Fatal("persisted name", e)
	}
}

func TestPersonalRecycleBinCannotActOnSharedOrRevokedEntries(t *testing.T) {
	s, ts, admin := coreFixture(t)
	change := func(fields map[string]any) {
		t.Helper()
		fields["revision"] = s.store.Snapshot().Revision
		admin.call(200, "POST", "/api/policy", fields)
	}
	change(map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "quota": 5})
	// Both can delete in this folder. This alone must not allow viewing
	// or restoring another person's deleted files.
	change(map[string]any{"action": "rule", "rule": model.Rule{Subject: "user:tester", Path: "/local/user/reader", Allow: model.All}})
	m := makeBrowser(t, ts)
	m.csrf = parse(t, m.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	const file = "/local/user/reader/doc"
	m.call(200, "PUT", "/api/files?view=personal&path="+file, "hello")
	admin.call(200, "GET", "/api/content?view=personal&path="+file, nil)
	out := parse(t, m.call(200, "POST", "/api/files?view=personal", map[string]string{"action": "trash", "path": file}))
	token := out["id"].(string)
	if out["user"] != "reader" || !strings.Contains(string(m.call(200, "GET", "/api/trash?view=personal&paged=1", nil)), token) {
		t.Fatal("personal deletion missing")
	}
	m.call(403, "GET", "/api/trash?view=admin", nil)
	m.call(507, "PUT", "/api/files?view=personal&path=/local/user/reader/full", "x")
	purge := map[string]string{"action": "purge", "id": token, "confirm": "PURGE"}
	restore := map[string]string{"action": "restore", "id": token}
	for _, suffix := range []string{"", "?view=personal"} {
		if strings.Contains(string(admin.call(200, "GET", "/api/trash"+suffix, nil)), token) {
			t.Fatal("cross-account listing")
		}
		admin.call(403, "POST", "/api/files"+suffix, restore)
		admin.call(403, "POST", "/api/files"+suffix, purge)
	}
	if !strings.Contains(string(admin.call(200, "GET", "/api/trash?paged=1&view=admin", nil)), token) {
		t.Fatal("admin listing")
	}
	change(map[string]any{"action": "rule", "rule": model.Rule{Subject: "user:reader", Path: "/local/user/reader", Deny: model.Delete}})
	if strings.Contains(string(m.call(200, "GET", "/api/trash?view=personal", nil)), token) {
		t.Fatal("stale permission")
	}
	m.call(403, "POST", "/api/files?view=personal", restore)
	m.call(403, "POST", "/api/files?view=personal", purge)
	admin.call(200, "POST", "/api/files?view=admin", restore)
	if got := string(m.call(200, "GET", "/api/content?view=personal&path="+file, nil)); got != "hello" {
		t.Fatal(got)
	}
	out = parse(t, admin.call(200, "POST", "/api/files?view=admin", map[string]string{"action": "trash", "path": file}))
	purge["id"] = out["id"].(string)
	admin.call(200, "POST", "/api/files?view=admin", purge)
	m.call(200, "PUT", "/api/files?view=personal&path=/local/user/reader/full", "ok")
}

func TestFileViewsAndHomeGrants(t *testing.T) {
	s, ts, b := coreFixture(t)
	change := func(code int, fields map[string]any) {
		t.Helper()
		fields["revision"] = s.store.Snapshot().Revision
		b.call(code, "POST", "/api/policy", fields)
	}
	change(200, map[string]any{"action": "addGroup", "name": "family"})
	change(200, map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "quota": 5, "groups": []string{"family"}})
	b.call(200, "PUT", "/api/files?view=admin&path=/local/user/reader/note", "hello")
	b.call(403, "GET", "/api/content?view=personal&path=/local/user/reader/note", nil)
	b.call(403, "POST", "/api/files?view=personal", map[string]any{"action": "trash", "path": "/local/user/reader/note"})
	b.call(200, "PUT", "/api/files?view=personal&path=/local/user/tester/welcome", "first")
	m := makeBrowser(t, ts)
	me := parse(t, m.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))
	if me["home"] != "/local/user/reader" || me["quota"] != float64(5) {
		t.Fatal("missing home or quota")
	}
	m.csrf = me["csrf"].(string)
	m.call(403, "GET", "/api/files?view=admin&path=/local", nil)
	m.call(403, "GET", "/api/quota?user=tester", nil)
	m.call(403, "POST", "/api/uploads?view=admin", map[string]any{"action": "begin", "path": "/local/user/reader/evil", "size": 1})
	m.call(200, "GET", "/api/content?view=personal&path=/local/user/reader/note", nil)
	m.call(507, "PUT", "/api/files?view=personal&path=/local/user/reader/over", "1")
	m.call(507, "POST", "/api/uploads", map[string]any{"action": "begin", "path": "/local/user/reader/new", "size": 1})
	change(200, map[string]any{"action": "quota", "name": "reader", "pool": "local", "quota": 7})
	m.call(200, "PUT", "/api/files?view=personal&path=/local/user/reader/new", "ok")
	if parse(t, m.call(200, "GET", "/api/quota", nil))["used"] != float64(7) {
		t.Fatal("wrong usage")
	}
	rule := func(p string, allow, deny model.Access) {
		change(200, map[string]any{"action": "rule", "rule": model.Rule{Subject: "group:family", Path: p, Allow: allow, Deny: deny}})
	}
	rule("/local", model.All, 0)
	m.call(403, "GET", "/api/content?path=/local/user/tester/welcome", nil)
	rule("/local/user/tester", model.Browse|model.Read, 0)
	m.call(200, "GET", "/api/content?path=/local/user/tester/welcome", nil)
	m.call(403, "PUT", "/api/files?path=/local/user/tester/denied", "file")
	rule("/local/user/reader", 0, model.Read)
	m.call(403, "GET", "/api/content?path=/local/user/reader/note", nil)
	change(400, map[string]any{"action": "homePool", "name": "offline"})
	if e := os.MkdirAll(filepath.Join(s.dir, "mnt", "bay", "data"), 0700); e != nil {
		t.Fatal(e)
	}
	change(200, map[string]any{"action": "homePool", "name": "bay"})
	if parse(t, m.call(200, "GET", "/api/session", nil))["home"] != "/bay/user/reader" {
		t.Fatal("pool did not switch")
	}
	m.call(200, "PUT", "/api/files?path=/bay/user/reader/hello", "ok")
	m.call(403, "GET", "/api/content?path=/local/user/reader/note", nil)
	if string(b.call(200, "GET", "/api/content?view=admin&path=/local/user/reader/note", nil)) != "hello" {
		t.Fatal("old files lost")
	}
}

func TestPolicyHomesAtCapacity(t *testing.T) {
	store, e := model.Open(filepath.Join(t.TempDir(), "policy"))
	if e != nil {
		t.Fatal(e)
	}
	if err := store.Update(func(s *model.State) error {
		pw := secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}
		names := []string{}
		for i := 0; i < 512; i++ {
			name := fmt.Sprintf("pilot%03d", i)
			role := "member"
			if i == 0 {
				role = "admin"
			}
			names = append(names, name)
			s.Users[name] = model.Account{Role: role, Revision: 1, Password: pw, Quota: 250, PoolQuotas: map[string]int64{"pool255": 999}}
		}
		s.HomePool = "pool000"
		s.PoolUsers = map[string][]string{}
		for i := 0; i < 256; i++ {
			s.PoolUsers[fmt.Sprintf("pool%03d", i)] = names
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := Server{store: store}
	raw, e := json.Marshal(s.policyInfo("compact"))
	if e != nil || len(raw) > 140000 || strings.Contains(string(raw), "pool255") {
		t.Fatal(e, len(raw))
	}
	t.Log("compact account response bytes", len(raw))
	d := store.Snapshot()
	path := fmt.Sprintf("/api/policy?view=homes&revision=%d&start=", d.Revision)
	for _, v := range []struct {
		q               string
		index, n, count int
		home            string
		limit           int
	}{
		{"0", 0, 16, 512, "pool000", 250}, {"512", 496, 16, 512, "pool000", 250}, {"16&q=备份池&pool=pool255", 16, 16, 512, "pool255", 999},
		{"16&q=/pool255/user/pilot511", 511, 1, 1, "pool255", 999}, {"0&q=PILOT301", 301, 1, 1, "pool000", 250},
	} {
		r := httptest.NewRequest("GET", path+v.q, nil)
		out, e := policyPage(d, r)
		if e != nil {
			t.Fatal(e)
		}
		raw, e = json.Marshal(out)
		if e != nil || len(raw) > 4800 {
			t.Fatal(e, len(raw))
		}
		t.Log("home page", v.q, "bytes", len(raw))
		page := parse(t, raw)
		items := page["items"].([]any)
		if page["total"] != float64(v.count) || len(items) != v.n {
			t.Fatal(v, page["total"], len(items))
		}
		row := items[0].(map[string]any)
		if row["index"] != float64(v.index) || row["count"] != 256.0 {
			t.Fatal("wrong user", v, row)
		}
		preview := row["preview"].([]any)
		p := preview[0].(map[string]any)
		if len(preview) > 2 || p["path"] != "/"+v.home+"/user/"+row["name"].(string) || p["limit"] != float64(v.limit) {
			t.Fatal("wrong preview", row)
		}
	}
	for _, q := range []string{"-1", "1", "528", "0&pool=..", "0&q=%FF"} {
		if _, err := policyPage(d, httptest.NewRequest("GET", path+q, nil)); err == nil {
			t.Fatal("accepted", q)
		}
	}
}
