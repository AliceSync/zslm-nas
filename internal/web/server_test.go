package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/notify"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestAgentDuringRestart(t *testing.T) {
	client := host.NewClient(filepath.Join(t.TempDir(), "control.sock"))
	_, err := client.Do(t.Context(), host.Request{Op: "inventory"})
	if code, text := status(err); code != 503 || text != host.ErrUnavailable.Error() {
		t.Fatalf("absent control socket: %d %q (%v)", code, text, err)
	}
	if code, _ := status(os.ErrNotExist); code != 404 {
		t.Fatal("a genuinely missing file must still be 404")
	}
}

type browser struct {
	t                         *testing.T
	client                    *http.Client
	base, csrf, dav, davLogin string
}

func makeBrowser(t *testing.T, ts *httptest.Server) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, client: &http.Client{Transport: ts.Client().Transport, Jar: jar, Timeout: 10 * time.Second}, base: ts.URL}
}
func (b *browser) call(code int, method, path string, in any, h ...string) []byte {
	b.t.Helper()
	var body io.Reader
	content := "application/json"
	if text, ok := in.(string); ok {
		body = strings.NewReader(text)
		content = "application/octet-stream"
	} else if in != nil {
		raw, e := json.Marshal(in)
		if e != nil {
			b.t.Fatal(e)
		}
		body = bytes.NewReader(raw)
	}
	req, e := http.NewRequest(method, b.base+path, body)
	if e != nil {
		b.t.Fatal(e)
	}
	req.Header.Set("Content-Type", content)
	req.Header.Set("X-ZSLM-NAS", "1")
	req.Header.Set("X-CSRF-Token", b.csrf)
	if strings.HasPrefix(path, "/dav") && b.dav != "" {
		req.SetBasicAuth(b.davLogin, b.dav)
	}
	for i := 0; i < len(h); i += 2 {
		req.Header.Set(h[i], h[i+1])
	}
	resp, e := b.client.Do(req)
	if e != nil {
		b.t.Fatal(e)
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(resp.Body)
	if e != nil {
		b.t.Fatal(e)
	}
	if resp.StatusCode != code {
		b.t.Fatalf("%s %s %d, want %d: %.300s", method, path, resp.StatusCode, code, data)
	}
	if strings.HasPrefix(path, "/api/") && resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		b.t.Error("missing security headers")
	}
	return data
}
func parse(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if e := json.Unmarshal(body, &out); e != nil {
		t.Fatalf("invalid response %.300s", body)
	}
	return out
}

const testPW = "random test passphrase with spaces"

func fixture(t *testing.T, setup bool) (*Server, *httptest.Server, *browser) {
	return fixtureNotify(t, setup, nil)
}

var fixtureComponent func(context.Context, *Server) component

func fixtureNotify(t *testing.T, setup bool, sender notify.Transport) (*Server, *httptest.Server, *browser) {
	t.Helper()
	dir := t.TempDir()
	volumes := filepath.Join(dir, "mnt")
	if e := os.MkdirAll(filepath.Join(volumes, "local/data"), 0700); e != nil {
		t.Fatal(e)
	}
	s, e := New(Config{testComponent: fixtureComponent, Notifications: sender, Dir: dir, Volumes: volumes, Host: host.NewDemo(volumes)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	b := makeBrowser(t, ts)
	if setup {
		data := parse(t, b.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))
		b.csrf = data["csrf"].(string)
		if _, e = os.Stat(filepath.Join(dir, "bootstrap.key")); !os.IsNotExist(e) {
			t.Error("bootstrap file should not be created")
		}
	}
	return s, ts, b
}
func TestOriginAndAuthentication(t *testing.T) {
	s, _, b := fixture(t, false)
	if !parse(t, b.call(200, "GET", "/api/session", nil))["setup"].(bool) {
		t.Fatal("expected first run")
	}
	b.call(401, "GET", "/api/files", nil)
	b.call(403, "POST", "/api/login", credential{Demo: true}, "Origin", "https://untrusted.example")
	b.call(403, "POST", "/api/setup", credential{Demo: true}, "X-ZSLM-NAS", "")
	b.call(401, "POST", "/api/login", credential{Demo: true})
	b.call(400, "POST", "/api/setup", credential{User: "root", Password: testPW})
	b.call(400, "POST", "/api/setup", credential{User: "tester", Password: "bad"})
	b.call(400, "POST", "/api/setup", map[string]string{"user": "tester", "password": testPW, "token": "obsolete"})
	if s.allowed(httptest.NewRequest("GET", "http://nas/api/session", nil)) {
		t.Fatal("production over plaintext")
	}
	for _, addr := range []string{"203.0.113.4:123", "8.8.8.8:456", "[2001:4860:4860::8888]:80"} {
		r := httptest.NewRequest("GET", "https://nas/api/session", nil)
		r.RemoteAddr = addr
		r.TLS = &tls.ConnectionState{}
		if !s.allowed(r) {
			t.Fatal("rejected TLS client", addr)
		}
	}
	for _, a := range []string{"192.168.1.100:2345", "[fd11::10]:10", "127.0.0.1:12"} {
		r := httptest.NewRequest("GET", "https://nas/api/session", nil)
		r.RemoteAddr = a
		if !s.allowed(r) {
			t.Fatal("private IP", a)
		}
	}
}

func TestWebFileManagementAndDAV(t *testing.T) {
	s, _, b := fixture(t, true)
	b.call(409, "POST", "/api/setup", credential{User: "evil", Password: testPW})
	b.call(403, "POST", "/api/files", map[string]string{"action": "mkdir", "path": "/local/sub"}, "X-CSRF-Token", "wrong")
	b.call(200, "POST", "/api/files", map[string]string{"action": "mkdir", "path": "/local/sub"})
	b.call(200, "PUT", "/api/files?path=/local/sub/file.txt", "hello world")
	b.call(409, "PUT", "/api/files?path=/local/sub/file.txt", "bad")
	b.call(400, "PUT", "/api/files?path=/local/../bad", "bad")
	body := b.call(206, "GET", "/api/content?path=/local/sub/file.txt", nil, "Range", "bytes=1-4")
	if string(body) != "ello" {
		t.Fatal(string(body))
	}
	b.call(200, "PUT", "/api/files?path=/local/sub/test.html", "<script>bad()</script>")
	resp, e := b.client.Get(b.base + "/api/content?path=/local/sub/test.html&inline=1")
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.Header.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Error("HTML rendered inline")
	}
	b.call(401, "PROPFIND", "/dav/", nil, "Depth", "1")
	key, id := addDAV(t, b, "sub", "/local/sub", "write")
	b.davLogin, b.dav = "zs_sub", key
	raw := b.call(207, "PROPFIND", "/dav/sub/", nil, "Depth", "1")
	if !strings.Contains(string(raw), "/dav/sub/file.txt") {
		t.Fatal(string(raw))
	}
	b.call(403, "PROPFIND", "/dav/sub/", nil, "Depth", "infinity")
	b.call(201, "PUT", "/dav/sub/dav.txt", "sync")
	b.call(412, "PUT", "/dav/sub/dav.txt", "bad", "If-None-Match", "*")
	b.call(412, "DELETE", "/dav/sub/dav.txt", nil, "If-Match", "stale")
	b.call(400, "MOVE", "/dav/sub/dav.txt", nil, "Destination", "https://foreign.example/dav/local/away")
	b.call(201, "COPY", "/dav/sub/dav.txt", nil, "Destination", b.base+"/dav/sub/another.txt")
	b.call(204, "DELETE", "/dav/sub/dav.txt", nil)
	editDAV(t, b, "delete", id)
	b.call(401, "GET", "/dav/sub/another.txt", nil)
	for _, file := range []string{"policy.json", "audit.jsonl"} {
		data, e := os.ReadFile(filepath.Join(s.dir, file))
		if e != nil || bytes.Contains(data, []byte(testPW)) || bytes.Contains(data, []byte(b.dav)) {
			t.Fatal("secret in", file, e)
		}
	}
}

func TestPolicyAndRevocation(t *testing.T) {
	s, ts, admin := fixture(t, true)
	member := makeBrowser(t, ts)
	change := func(fields map[string]any) {
		t.Helper()
		fields["revision"] = s.store.Snapshot().Revision

		raw := admin.call(200, "POST", "/api/policy", fields)
		if bytes.Contains(raw, []byte("Salt")) || bytes.Contains(raw, []byte("password")) {
			t.Fatal("private state disclosed")
		}
	}
	change(map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW})
	got := parse(t, member.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))
	member.csrf = got["csrf"].(string)
	if home := parse(t, member.call(200, "GET", "/api/files?path=/local", nil)); len(home["items"].([]any)) != 1 {
		t.Error("default home isolation", home)
	}
	member.call(403, "GET", "/api/files?path=/local/user/tester", nil)
	member.call(403, "GET", "/api/host?op=inventory", nil)
	member.call(403, "GET", "/api/host?op=vm-network", nil)
	member.call(403, "GET", "/api/host?op=vm-networks", nil)
	member.call(403, "POST", "/api/host", map[string]any{"request": map[string]string{"op": "vm-network", "name": "default", "action": "start"}})
	if _, ok := parse(t, member.call(200, "GET", "/api/overview", nil))["alerts"]; ok {
		t.Fatal("storage alerts exposed")
	}
	if _, ok := parse(t, admin.call(200, "GET", "/api/overview", nil))["alerts"]; !ok {
		t.Fatal("missing admin alerts")
	}
	admin.call(403, "GET", "/api/host?op=health", nil)
	member.call(403, "GET", "/api/policy", nil)
	member.call(403, "GET", "/api/application-directories?path=/local&user=tester", nil)
	rows := member.call(200, "GET", "/api/plugins", nil)
	if !bytes.Contains(rows, []byte("/local/user/reader")) || bytes.Contains(rows, []byte("/local/user/tester")) {
		t.Fatal("incorrect storage tool home")
	}
	member.call(404, "GET", "/api/report?id=index", nil)
	member.call(200, "GET", "/api/plugins?view=folders&path=/local/user/reader", nil)
	member.call(403, "GET", "/api/plugins?view=folders&path=/local/user/tester", nil)
	admin.call(403, "GET", "/api/plugins?view=folders&path=/local/user/reader", nil)
	member.call(400, "POST", "/api/plugins", map[string]any{"action": "scope", "id": "index"})
	member.call(400, "POST", "/api/plugins", map[string]any{"action": "run", "id": "index", "subtree": "/local/user/reader"})
	member.call(400, "POST", "/api/plugins", map[string]any{"id": "index", "action": "save"})
	member.call(400, "POST", "/api/plugins", map[string]any{"id": "index", "action": "run", "grant": map[string]string{"source": "/local/user/tester"}})
	admin.call(404, "GET", "/api/access?user=plugin:dedup&path=/local", nil)
	admin.call(404, "GET", "/api/application-directories?user=tester&path=/local", nil)
	admin.call(400, "POST", "/api/policy", map[string]any{"revision": s.store.Snapshot().Revision, "action": "rule", "rule": model.Rule{Path: "/local", Subject: "plugin:dedup", Allow: model.All}})
	member.call(403, "GET", "/api/downloads", nil)
	member.call(403, "POST", "/api/downloads", map[string]any{"action": "add"})
	member.call(403, "POST", "/api/console", map[string]string{"kind": "ssh"})
	change(map[string]any{"action": "rule", "rule": model.Rule{Path: "/local", Subject: "user:reader", Allow: model.Read | model.Browse}})
	member.call(200, "GET", "/api/files?path=/local", nil)
	member.call(403, "PUT", "/api/files?path=/local/x", "file")
	if s.extra != nil {
		change(map[string]any{"action": "updateUser", "name": "reader", "role": "member", "downloads": true})
		member.call(401, "GET", "/api/downloads", nil)
		granted := parse(t, member.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))
		if granted["downloads"] != true {
			t.Fatal("grant not reflected")
		}
		member.csrf = granted["csrf"].(string)
		member.call(200, "GET", "/api/downloads", nil)
		member.call(403, "POST", "/api/downloads", map[string]any{"action": "add", "direct": true})
		member.call(403, "POST", "/api/downloads", map[string]any{"action": "add", "url": "https://example.com/file", "sha256": secure.Digest("content"), "path": "/local/file"})
	}
	change(map[string]any{"action": "updateUser", "name": "reader", "role": "member", "disabled": true})
	member.call(401, "GET", "/api/files?path=/local", nil)
	admin.call(200, "POST", "/api/host", map[string]any{"request": host.Request{Op: "service", Name: "ssh.service", Action: "stop"}})
	admin.call(401, "POST", "/api/host", map[string]any{"request": host.Request{Op: "commit"}, "password": "wrong"})
	admin.call(403, "POST", "/api/host", map[string]any{"request": host.Request{Op: "plugin", Name: "verify", Action: "start"}})
	admin.call(200, "POST", "/api/logout", nil)
	admin.call(401, "GET", "/api/overview", nil)
}
func TestRateLimitAndSessionExpiry(t *testing.T) {
	s, _, b := fixture(t, true)
	for i := 0; i < 12; i++ {
		if !s.auth.allow("fake:key", 12) {
			t.Fatal(i)
		}
	}
	if s.auth.allow("fake:key", 12) {
		t.Fatal("missing limit")
	}
	s.auth.mu.Lock()
	for id, a := range s.auth.active {
		a.Touch = time.Now().Add(-sessionIdle)
		s.auth.active[id] = a
	}
	s.auth.mu.Unlock()
	b.call(401, "GET", "/api/overview", nil)
}
func TestHealthOfStaticDemo(t *testing.T) {
	tmp := t.TempDir()
	volumes := filepath.Join(tmp, "mnt")
	s, e := New(Config{Demo: true, Dir: tmp, Volumes: volumes, Host: host.NewDemo(volumes)})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ts := httptest.NewServer(s)
	defer ts.Close()
	b := makeBrowser(t, ts)
	res := parse(t, b.call(200, "POST", "/api/login", credential{Demo: true}))
	b.csrf = fmt.Sprint(res["csrf"])
	b.call(200, "GET", "/api/overview", nil)
	b.call(200, "GET", "/coast.png", nil)
	req := httptest.NewRequest("GET", "http://malicious.example/api/session", nil)
	req.RemoteAddr = "127.0.0.1:5678"
	if s.allowed(req) {
		t.Fatal("DNS rebinding")
	}
	if secure.Same("", "") {
		t.Fatal("empty token")
	}
}

func TestStaleWebAndDAVConditions(t *testing.T) {
	_, _, b := fixture(t, true)
	const p = "/local/user/tester/doc.txt"
	b.call(200, "PUT", "/api/files?path="+p, "old")
	meta := parse(t, b.call(200, "GET", "/api/stat?path="+p, nil))
	tag := meta["etag"].(string)
	b.call(200, "PUT", "/api/files?path="+p+"&etag="+tag, "new contents")
	b.call(409, "GET", "/api/content?path="+p+"&etag="+tag, nil)
	for _, op := range []string{"move", "trash", "copy", "sha256"} {
		b.call(409, "POST", "/api/files", map[string]string{"action": op, "path": p, "to": "/local/new", "etag": tag})
	}
	b.dav, _ = addDAV(t, b, "tester", "/local/user/tester", "write")
	b.davLogin = "zs_tester"
	const dp = "/dav/tester/doc.txt"
	newTag := parse(t, b.call(200, "GET", "/api/stat?path="+p, nil))["etag"].(string)
	b.call(412, "PUT", dp, "bad", "If-None-Match", `W/"`+newTag+`"`)
	b.call(412, "PUT", dp, "bad", "If-Match", `W/"`+newTag+`"`)
	b.call(412, "DELETE", dp, nil, "If-None-Match", `"`+newTag+`"`)
	b.call(412, "MOVE", dp, nil, "If-Match", `"`+tag+`"`, "Destination", "/dav/tester/old")
	if data := string(b.call(200, "GET", dp, nil)); data != "new contents" {
		t.Fatal(data)
	}
	b.call(201, "MOVE", dp, nil, "If-Match", `"other", "`+newTag+`"`, "Destination", "/dav/tester/new")
}

func TestPurgeRequiresConfirmation(t *testing.T) {
	_, _, b := fixture(t, true)
	target := "/local/temporary"
	b.call(200, "PUT", "/api/files?path="+target, "preserve")
	out := parse(t, b.call(200, "POST", "/api/files", map[string]any{"action": "trash", "path": target}))
	body := map[string]any{"action": "purge", "id": out["id"]}
	b.call(400, "POST", "/api/files?view=admin", body)
	body["confirm"] = "PURGE"
	if list := b.call(200, "GET", "/api/trash?view=admin&paged=1", nil); !bytes.Contains(list, []byte(target)) {
		t.Fatal("missing item after denied purge")
	}
	b.call(200, "POST", "/api/files?view=admin", body)
	if list := b.call(200, "GET", "/api/trash?view=admin&paged=1", nil); bytes.Contains(list, []byte(target)) {
		t.Fatal("purge did not complete")
	}
}
