package web

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestDevicePaths(t *testing.T) {
	for _, r := range []struct{ input, root, want string }{
		{"/dav/", "/", "/"},
		{"/dav/", "/data/相册", "/data/相册"},
		{"/dav/旅行/June/", "/data/相册", "/data/相册/旅行/June"},
		{"/dav/local/file", "/", "/local/file"},
		{"/dav/local/../x", "/data", ""},
		{"/dav/..", "/data/相册", ""},
		{"/dav/./file", "/data", ""},
		{"/dav//", "/data", ""},
		{"/dav/local/.zslmnas-trash", "/", ""},
		{"/dav/.zslmnas-staging", "/data", ""},
		{"/other/food", "/data", ""},
	} {
		got, e := davPath(r.input, r.root)
		if got != r.want || (e == nil) != (r.want != "") {
			t.Errorf("%v got %q %v", r, got, e)
		}
	}
}

func manageDAV(t *testing.T, b *browser, code int, fields map[string]any) map[string]any {
	t.Helper()
	fields["protocol"] = "webdav"
	fields["revision"] = parse(t, b.call(200, "GET", "/api/shares?protocol=webdav", nil))["revision"]
	return parse(t, b.call(code, "POST", "/api/shares", fields))
}
func editDAV(t *testing.T, b *browser, action, id string) map[string]any {
	t.Helper()
	return manageDAV(t, b, 200, map[string]any{"action": action, "id": id})
}
func addDAV(t *testing.T, b *browser, name, root, mode string) (string, string) {
	t.Helper()
	result := manageDAV(t, b, 200, map[string]any{"action": "add", "name": name, "root": root, "mode": mode, "days": 7})
	token := result["password"].(string)
	if result["login"] != "zs_"+name || len(token) < 32 {
		t.Fatal("bad independent credential")
	}
	for _, path := range []string{"/api/session", "/api/shares?protocol=webdav", "/api/policy", "/api/events"} {
		raw := string(b.call(200, "GET", path, nil))
		if strings.Contains(raw, token) || strings.Contains(raw, secure.Digest(token)) {
			t.Fatal("credential disclosed", path)
		}
	}
	return token, result["id"].(string)
}

func TestScopedWebDAVDevices(t *testing.T) {
	s, _, b := fixture(t, true)
	root := "/local/相册"
	b.call(200, "POST", "/api/files", map[string]string{"action": "mkdir", "path": root})
	b.call(200, "PUT", "/api/files?path="+url.QueryEscape(root+"/花.txt"), "spring")
	b.call(200, "PUT", "/api/files?path=/local/private", "hidden")
	phone, id := addDAV(t, b, "phone", root, "read")
	submit, sid := addDAV(t, b, "scanner", root, "submit")
	disk, did := addDAV(t, b, "desktop", root, "write")
	for _, g := range []map[string]any{
		{"action": "add", "root": root, "name": "phone", "mode": "read"},
		{"action": "add", "root": root, "name": "invalid", "days": 502, "mode": "read"},
		{"action": "add", "root": "/local", "name": "whole", "mode": "read"},
		{"action": "add", "root": root, "name": "public", "mode": "write", "guest": true, "clients": []string{"192.168.2.10"}},
	} {
		manageDAV(t, b, 400, g)
	}
	b.call(409, "POST", "/api/files", map[string]string{"action": "move", "path": root, "to": "/local/unpinned"})
	p := "/dav/phone/" + url.PathEscape("花.txt")
	b.davLogin, b.dav = "tester", testPW
	b.call(401, "GET", p, nil)
	b.davLogin, b.dav = "zs_phone", phone
	if v := string(b.call(200, "GET", p, nil)); v != "spring" {
		t.Fatal(v)
	}
	listing := string(b.call(207, "PROPFIND", "/dav/phone/", nil, "Depth", "1"))
	if !strings.Contains(listing, p) || strings.Contains(listing, "local") || strings.Contains(listing, "相册") || strings.Contains(listing, "private") {
		t.Fatal(listing)
	}
	b.call(404, "GET", "/dav/phone/private", nil)
	b.call(400, "GET", "/dav/phone/%2e%2e/private", nil)
	b.call(401, "GET", "/dav/desktop/other", nil)
	b.call(403, "DELETE", p, nil)
	b.call(403, "PUT", "/dav/phone/new", "file")
	b.davLogin, b.dav = "zs_scanner", submit
	sp := "/dav/scanner/" + url.PathEscape("花.txt")
	b.call(207, "PROPFIND", "/dav/scanner/", nil, "Depth", "1")
	b.call(403, "GET", sp, nil)
	b.call(403, "HEAD", sp, nil)
	b.call(403, "PUT", sp, "blocked")
	b.call(403, "COPY", sp, nil, "Destination", "/dav/scanner/else")
	b.call(201, "MKCOL", "/dav/scanner/NewFolder", nil)
	b.call(201, "PUT", "/dav/scanner/NewFolder/document", "safe")
	b.call(403, "PUT", "/dav/scanner/NewFolder/document", "denied")
	b.davLogin, b.dav = "zs_desktop", disk
	dp := "/dav/desktop/" + url.PathEscape("花.txt")
	b.call(403, "DELETE", "/dav/desktop/", nil)
	b.call(400, "MOVE", dp, nil, "Destination", "/dav/desktop/../private")
	b.call(400, "MOVE", dp, nil, "Destination", "/dav/scanner/other")
	b.call(201, "COPY", dp, nil, "Destination", "/dav/desktop/other")
	if got := string(b.call(200, "GET", "/dav/desktop/NewFolder/document", nil)); got != "safe" {
		t.Fatal(got)
	}
	editDAV(t, b, "delete", id)
	b.davLogin, b.dav = "zs_phone", phone
	b.call(401, "GET", p, nil)
	b.davLogin, b.dav = "zs_desktop", disk
	b.call(200, "GET", dp, nil)
	next := editDAV(t, b, "rotate", did)
	b.call(401, "GET", dp, nil)
	b.dav = next["password"].(string)
	b.call(200, "GET", dp, nil)
	if e := s.store.Update(func(d *model.State) error {
		for i := range d.Shares {
			d.Shares[i].Created = time.Now().Add(-2 * time.Hour)
			d.Shares[i].Expires = time.Now().Add(-time.Minute)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	b.call(401, "GET", dp, nil)
	editDAV(t, b, "delete", next["id"].(string))
	editDAV(t, b, "delete", sid)
	b.call(200, "POST", "/api/files", map[string]string{"action": "move", "path": root, "to": "/local/unpinned"})
}

func TestShareAdministrationAndQuota(t *testing.T) {
	s, ts, b := coreFixture(t)
	b.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "quota": 5, "revision": s.store.Snapshot().Revision})
	member := makeBrowser(t, ts)
	member.csrf = parse(t, member.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	member.call(403, "GET", "/api/shares?protocol=webdav", nil)
	member.call(403, "POST", "/api/shares", map[string]any{"action": "add", "protocol": "webdav", "root": "/local/user/reader"})
	member.call(400, "POST", "/api/account", map[string]any{"action": "dav", "root": "/local/user/reader"})
	b.dav, _ = addDAV(t, b, "photos", "/local/user/reader", "write")
	b.davLogin = "zs_photos"
	b.call(201, "PUT", "/dav/photos/file", "12345")
	b.call(507, "PUT", "/dav/photos/other", "6")
	member.call(200, "GET", "/api/content?path=/local/user/reader/file", nil)
	b.call(204, "DELETE", "/dav/photos/file", nil)
	b.call(507, "PUT", "/dav/photos/other", "6")
}

// http.ServeContent uses the live server's response deadline support.
type davRecorder struct{ *httptest.ResponseRecorder }

func (davRecorder) SetWriteDeadline(time.Time) error { return nil }

func TestGuestDAVDirectLANOnly(t *testing.T) {
	s, _, b := fixture(t, true)
	root := "/local/guest"
	b.call(200, "POST", "/api/files", map[string]string{"action": "mkdir", "path": root})
	b.call(200, "PUT", "/api/files?path="+root+"/sample", "lan")
	grant := manageDAV(t, b, 200, map[string]any{"action": "add", "name": "lan", "root": root, "mode": "read", "guest": true, "clients": []string{"10.83.27.2"}})
	if grant["password"] != nil || grant["login"] != nil {
		t.Fatal("guest generated a password")
	}
	get := func(method, ip, proxy string, relay bool, want int) {
		t.Helper()
		req := httptest.NewRequest(method, "https://nas.test/dav/lan/sample", nil)
		req.RemoteAddr = ip + ":3421"
		if proxy != "" {
			req.Header.Set(proxy, "10.83.27.2")
		}
		if relay {
			req = req.WithContext(context.WithValue(req.Context(), remoteKey{}, &remote{}))
		}
		w := davRecorder{httptest.NewRecorder()}
		s.dav(w, req)
		if w.Code != want || want == 200 && w.Body.String() != "lan" {
			t.Fatalf("%s %s %q remote=%t status=%d, want %d", method, ip, proxy, relay, w.Code, want)
		}
	}
	get("GET", "10.83.27.2", "", false, 200)
	get("PUT", "10.83.27.2", "", false, 403)
	get("GET", "10.83.27.3", "", false, 401)
	get("GET", "10.83.27.2", "", true, 401)
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP"} {
		get("GET", "10.83.27.2", h, false, 401)
		get("GET", "10.83.27.3", h, false, 401)
	}
	editDAV(t, b, "delete", grant["id"].(string))
	get("GET", "10.83.27.2", "", false, 401)
}

func TestDAVAuditAndAdministratorDelivery(t *testing.T) {
	s, _, b := coreFixture(t)
	b.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	key, id := addDAV(t, b, "camera", "/local/user/tester", "write")
	b.davLogin, b.dav = "zs_camera", key
	const p = "/dav/camera/photo"
	b.call(201, "PUT", p, "private-image-payload")
	b.call(200, "GET", p, nil)
	b.call(412, "PUT", p, "ignored", "If-None-Match", "*")
	b.call(201, "MOVE", p, nil, "Destination", "/dav/camera/holiday")
	b.call(415, "MKCOL", "/dav/camera/may", "not supported")
	records := string(b.call(200, "GET", "/api/logs?view=user", nil))
	for _, x := range []string{"private-image-payload", key, id, "export:"} {
		if strings.Contains(records, x) {
			t.Fatal("sensitive share detail in file audit")
		}
	}
	for _, x := range []string{"webdav:camera", "WebDAV GET", "WebDAV MOVE", "/local/user/tester/photo → /local/user/tester/holiday", "请求条件", "附带属性"} {
		if !strings.Contains(records, x) {
			t.Errorf("missing %q from administrator audit", x)
		}
	}
	system := string(b.call(200, "GET", "/api/logs?view=system", nil))
	if !strings.Contains(system, "WebDAV MOVE") {
		t.Fatal("share change missing from system log")
	}
	for _, r := range s.audit.logbook("reader", false, false) {
		if strings.HasPrefix(r.User, "webdav:") {
			t.Fatal("foreign file access in personal audit")
		}
	}
	for _, admin := range []bool{true, false} {
		user := "tester"
		if !admin {
			user = "reader"
		}
		rows, _ := s.inbox.Inbox(user, admin, 60)
		success, denied := false, false
		for _, r := range rows {
			if r.Title == "WebDAV 文件变更" {
				success = r.App == "shares" && r.Tab == "webdav"
			}
			if r.Title == "WebDAV 文件操作失败" {
				denied = r.App == "events" && r.Tab == "system"
			}
			if strings.Contains(r.Detail, "/local/") {
				t.Fatal("path in notification")
			}
		}
		if success != admin || denied != admin {
			t.Errorf("admin=%v success=%v denied=%v", admin, success, denied)
		}
	}
}
