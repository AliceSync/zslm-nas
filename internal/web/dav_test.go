package web

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/go-nas/internal/model"
	"github.com/AliceSync/go-nas/internal/secure"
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
		{"/dav/local/.gonas-trash", "/", ""},
		{"/dav/.gonas-staging", "/data", ""},
		{"/other/food", "/data", ""},
	} {
		got, e := davPath(r.input, r.root)
		if got != r.want || (e == nil) != (r.want != "") {
			t.Errorf("%v got %q %v", r, got, e)
		}
	}
}

func TestScopedWebDAVDevices(t *testing.T) {
	s, _, b := fixture(t, true)
	root := "/local/相册"
	b.call(200, "POST", "/api/files", map[string]string{"action": "mkdir", "path": root})
	b.call(200, "PUT", "/api/files?path="+url.QueryEscape(root+"/花.txt"), "spring")
	b.call(200, "PUT", "/api/files?path=/local/private", "hidden")
	grant := func(label, mode string) (string, string) {
		t.Helper()
		x := parse(t, b.call(200, "POST", "/api/account", map[string]any{"action": "dav", "password": testPW, "root": root, "label": label, "mode": mode, "days": 7}))
		token := x["token"].(string)
		raw := string(b.call(200, "GET", "/api/session", nil))
		if strings.Contains(raw, token) || strings.Contains(raw, secure.Digest(token)) {
			t.Fatal("token material disclosed")
		}
		for _, v := range x["session"].(map[string]any)["devices"].([]any) {
			device := v.(map[string]any)
			if device["label"] == label {
				return token, device["id"].(string)
			}
		}
		t.Fatal("missing device")
		return "", ""
	}
	phone, id := grant("手机", "")
	submit, _ := grant("投递", "submit")
	disk, _ := grant("电脑", "inherit")
	b.call(400, "POST", "/api/account", map[string]any{"action": "dav", "password": testPW, "root": root, "label": "手机", "days": 2})
	b.call(400, "POST", "/api/account", map[string]any{"action": "dav", "password": testPW, "root": root, "label": "invalid", "days": 502})
	b.call(409, "POST", "/api/files", map[string]string{"action": "move", "path": root, "to": "/local/unpinned"})
	p := "/dav/" + url.PathEscape("花.txt")
	b.dav = phone
	if v := string(b.call(200, "GET", p, nil)); v != "spring" {
		t.Fatal(v)
	}
	listing := string(b.call(207, "PROPFIND", "/dav/", nil, "Depth", "1"))
	if !strings.Contains(listing, p) || strings.Contains(listing, "local") || strings.Contains(listing, "相册") || strings.Contains(listing, "private") {
		t.Fatal(listing)
	}
	b.call(404, "GET", "/dav/private", nil)
	b.call(400, "GET", "/dav/%2e%2e/private", nil)
	b.call(403, "DELETE", p, nil)
	b.call(403, "PUT", "/dav/new", "file")
	b.dav = submit
	b.call(207, "PROPFIND", "/dav/", nil, "Depth", "1")
	b.call(403, "GET", p, nil)
	b.call(403, "HEAD", p, nil)
	b.call(403, "PUT", p, "blocked")
	b.call(403, "COPY", p, nil, "Destination", "/dav/else")
	b.call(201, "MKCOL", "/dav/NewFolder", nil)
	b.call(201, "PUT", "/dav/NewFolder/document", "safe")
	b.call(403, "PUT", "/dav/NewFolder/document", "denied")
	b.dav = disk
	b.call(403, "DELETE", "/dav/", nil)
	b.call(400, "MOVE", p, nil, "Destination", "/dav/../private")
	b.call(201, "COPY", p, nil, "Destination", "/dav/other")
	if got := string(b.call(200, "GET", "/dav/NewFolder/document", nil)); got != "safe" {
		t.Fatal(got)
	}
	b.call(200, "POST", "/api/account", map[string]any{"action": "revokeDAV", "device": id, "password": testPW})
	b.dav = phone
	b.call(401, "GET", p, nil)
	b.dav = disk
	b.call(200, "GET", p, nil)
	if e := s.store.Update(func(d *model.State) error {
		u := d.Users["tester"]
		for i := range u.DAV {
			u.DAV[i].Created = time.Now().Add(-2 * time.Hour)
			u.DAV[i].Expires = time.Now().Add(-time.Minute)
		}
		d.Users["tester"] = u
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	b.call(401, "GET", p, nil)
	b.call(200, "POST", "/api/files", map[string]string{"action": "move", "path": root, "to": "/local/unpinned"})
}

func TestDeviceCannotExceedOwner(t *testing.T) {
	s, _, b := fixture(t, true)
	if e := s.store.Update(func(d *model.State) error {
		u := d.Users["tester"]
		u.Role = "member"
		d.Users["tester"] = u
		d.Users["admin"] = model.Account{Password: u.Password, Revision: 1, Role: "admin"}
		d.Rules = []model.Rule{{Path: "/local", Subject: "user:tester", Allow: model.Browse | model.Read}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	b.csrf = parse(t, b.call(200, "POST", "/api/login", credential{User: "tester", Password: testPW}))["csrf"].(string)
	b.call(403, "POST", "/api/account", map[string]any{"action": "dav", "root": "/local", "mode": "submit", "password": testPW})
	b.dav = parse(t, b.call(200, "POST", "/api/account", map[string]any{"action": "dav", "root": "/local", "mode": "inherit", "password": testPW}))["token"].(string)
	b.call(207, "PROPFIND", "/dav/", nil, "Depth", "1")
	b.call(403, "PUT", "/dav/denied", "file")
	if e := s.store.Update(func(d *model.State) error { d.Rules = nil; return nil }); e != nil {
		t.Fatal(e)
	}
	b.call(403, "PROPFIND", "/dav/", nil, "Depth", "1")
	if e := s.store.Update(func(d *model.State) error {
		u := d.Users["tester"]
		u.Disabled = true
		d.Users["tester"] = u
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	b.call(401, "PROPFIND", "/dav/", nil, "Depth", "1")
}
