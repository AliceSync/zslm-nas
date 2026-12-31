package addon

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

func TestRelayConfinement(t *testing.T) {
	id := rand.Text()
	tag := `"` + strings.Repeat("a", 64) + `"`
	for _, v := range []Request{
		{"GET", "/api/state", tag, ""},
		{"GET", "/api/tasks/" + id + "/export", "", ""},
		{"POST", "/api/runs/" + id + "/verify", "", "{}"},
		{"GET", "/api/inbox?page=1&unread=true&task=" + id + "&q=%E7%BD%91", "", ""},
		{"PUT", "/api/secrets/private_key", "", "{}"},
		{"POST", "/api/capture", "", "plain input"},
	} {
		name, e := v.Route()
		if e != nil || strings.Contains(name, id) || strings.Contains(name, "private_key") || strings.Contains(name, "?") {
			t.Errorf("route redaction: %s %v", name, e)
		}
	}
	for _, v := range []Request{
		{"POST", "/api/login", "", "{}"}, {"PUT", "/api/permissions/exec", "", "{}"},
		{"PUT", "/api/permissions/private", "", "{}"}, {"GET", "https://localhost/api/state", "", ""},
		{"GET", "//example.invalid/api/state", "", ""}, {"GET", "/api/tasks/%2E%2E", "", ""},
		{"GET", "/api/tasks/:id", "", ""}, {"GET", "/api/tasks/" + id + "/..", "", ""},
		{"GET", "/api/state", tag + "\r\nCookie: x", ""}, {"GET", "/api/state", "", "body"},
		{"GET", "/api/state?x=y", "", ""}, {"GET", "/api/inbox?q=a&q=b", "", ""},
		{"GET", "/api/inbox?return=https://localhost", "", ""}, {"HEAD", "/api/state", "", ""},
		{"POST", "/api/events", "", "[]"}, {"POST", "/api/events", "", "{}{}"},
		{"GET", "/api/inbox?task=%0d%0a", "", ""}, {"DELETE", "/api/secrets/../", "", "{}"},
		{"POST", "/api/tasks", "", strings.Repeat(" ", (2<<20)+1) + "{}"},
	} {
		if _, err := v.Route(); err == nil {
			t.Errorf("accepted %s %s", v.Method, v.Path)
		}
	}
}
func TestStartupLinkAndTCPBinding(t *testing.T) {
	key := rand.Text() + rand.Text()
	start := "http://127.0.0.1:54321/#login="
	if p := readEndpoint(strings.NewReader("header\n" + start + key + "\n")); p == nil || p.addr != "127.0.0.1:54321" || p.key != key {
		t.Fatal("valid endpoint")
	}
	for _, in := range []string{start + key[:12], start + key + "x", "http://localhost:1234/#login=" + key,
		"http://127.0.0.1:443/#login=" + key, strings.Repeat(" ", 4097) + start + key, start + strings.Repeat("!", 52)} {
		if readEndpoint(strings.NewReader(in)) != nil {
			t.Fatal("startup link accepted")
		}
	}
	row := "17: 0100007F:0A01 0100007F:0B02 01 0000:0000 00:00000000 00000000 404 0 260454 1"
	check := func(s string, uid int) bool { return connectedOwner(strings.NewReader(s), 0xb02, 0xa01, uid) }
	if !check(row, 404) || check(row, 101) || check(strings.Replace(row, " 01 ", " 02 ", 1), 404) ||
		check(strings.Replace(row, " 260454 ", " 0 ", 1), 404) {
		t.Fatal("wrong process or socket state")
	}
}
func TestProviderDropsAmbientHeadersAndRedirects(t *testing.T) {
	key := rand.Text()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key || r.Header.Get("Cookie")+r.Header.Get("Origin") != "" {
			t.Error("credential flow")
		}
		switch r.URL.Path {
		case "/api/state":
			fmt.Fprint(w, `{"ok":true}`)
		case "/api/inbox":
			http.Redirect(w, r, "/unexpected", 302)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	p := newProvider(strings.TrimPrefix(srv.URL, "http://"), key)
	defer p.client.CloseIdleConnections()
	if v, e := p.call(t.Context(), Request{Method: "GET", Path: "/api/state"}); e != nil || v.Status != 200 {
		t.Fatal(e)
	}
	if _, e := p.call(t.Context(), Request{Method: "GET", Path: "/api/inbox"}); e != ErrUnavailable {
		t.Fatal("redirect", e)
	}
	if _, e := p.call(t.Context(), Request{Method: "POST", Path: "/api/login", Body: "{}"}); e != ErrRequest {
		t.Fatal("upstream login")
	}
	r := httptest.NewRequest("POST", "http://local/request", nil)
	r.Header.Set("X-UID", fmt.Sprint(os.Getuid()))
	w := httptest.NewRecorder()
	p.handler(os.Getuid(), nil).ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("client controlled identity")
	}
}
func TestRefusePersistedOverrides(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	if checkPolicy(p) != nil {
		t.Fatal("empty state")
	}
	for _, s := range []string{`{"version":4,"permissions":{"private":true}}`, `{"version":4,"permissions":{"localProxy":true}}`,
		`{"version":4,"permissions":{"exec":true}}`, `{"version":4}{}`, `{"version":3}`} {
		if os.WriteFile(p, []byte(s), 0600) != nil || checkPolicy(p) == nil {
			t.Error(s)
		}
	}
	if os.WriteFile(p, []byte(`{"version":4,"permissions":{"revision":3}}`), 0600) != nil || checkPolicy(p) != nil {
		t.Fatal("normal state")
	}
}
func TestOfficialDownloadOptIn(t *testing.T) {
	if os.Getenv("ZSLMNAS_AUTOTASK_ONLINE") != "1" {
		t.Skip("explicit network check only")
	}
	v := Releases()[0]
	proxy := os.Getenv("ZSLMNAS_AUTOTASK_PROXY")
	p, e := (netcfg.Profile{Proxy: proxy, Required: proxy != "", GitHubProxyDNS: proxy != ""}).Normalized()
	if e != nil {
		t.Fatal(e)
	}
	b, e := Download(t.Context(), p, v.Version, nil)
	if e != nil {
		t.Fatal(e)
	}
	got, e := Identify(b)
	if e != nil || got != v {
		t.Fatal("wrong release")
	}
}
