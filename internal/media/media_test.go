package media

import (
	"encoding/xml"
	"html"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func fixture(t *testing.T) (*Controller, *server) {
	t.Helper()
	root := t.TempDir()
	store, e := model.Open(filepath.Join(root, "policy.json"))
	if e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(root, "local/data/Media")
	if e = os.MkdirAll(filepath.Join(base, "albums"), 0700); e != nil {
		t.Fatal(e)
	}
	for name, value := range map[string]string{"a&b.mp3": "0123456789", "photo.png": "media", ".hidden.mp4": "hidden", "private.mp4": "hidden", "secret.txt": "secret", "albums/x.flac": "ab"} {
		if e = os.WriteFile(filepath.Join(base, name), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.Symlink("secret.txt", filepath.Join(base, "link.mp3")); e != nil {
		t.Fatal(e)
	}
	pw, _ := secure.NewPassword("temporary test passphrase")
	if e = store.Update(func(s *model.State) error {
		s.Users["alice"] = model.Account{Role: "admin", Revision: 1, Password: pw}
		s.Users["tv"] = model.Account{Role: "member", Revision: 1, Password: pw}
		s.Rules = []model.Rule{{Subject: "user:tv", Path: "/local", Allow: model.Browse | model.Read}, {Subject: "user:tv", Path: "/local/Media/private.mp4", Deny: model.Read}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	fs := vault.New(root, store)
	c := New(store, fs, true)
	t.Cleanup(c.Close)
	g := &model.MediaGrant{Root: "/local/Media", User: "tv", Host: "192.168.1.20", Clients: []string{"192.168.1.42"}}
	if e = c.Configure(g, store.Snapshot().Revision); e != nil {
		t.Fatal(e)
	}
	return c, newServer(store, fs, *store.Snapshot().Media)
}
func request(s *server, method, target, body, ip, extra string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, location(s.share)+target, strings.NewReader(body))
	r.RemoteAddr = ip + ":41333"
	if method == "POST" {
		r.Header.Set("SOAPAction", `"`+extra+`"`)
	} else if extra != "" {
		r.Header.Set("Range", extra)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func TestMediaAccessDiscoveryAndRevocation(t *testing.T) {
	c, s := fixture(t)
	client := s.share.Clients[0]
	for _, p := range []string{"/device.xml", "/cd.xml", "/cm.xml"} {
		w := request(s, "GET", p, "", client, "")
		if w.Code != 200 || xml.Unmarshal(w.Body.Bytes(), new(any)) != nil {
			t.Fatal(p, w.Code, w.Body.String())
		}
	}
	if w := request(s, "GET", "/device.xml", "", "192.168.1.43", ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := request(s, "SUBSCRIBE", "/events/cd", "", client, ""); w.Code != 412 {
		t.Fatal(w.Code)
	}
	browse := func(id, flag string) *httptest.ResponseRecorder {
		body := soapEnvelope(`<u:Browse xmlns:u="` + directoryURN + `"><ObjectID>` + id + `</ObjectID><BrowseFlag>` + flag + `</BrowseFlag><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>30</RequestedCount><SortCriteria/></u:Browse>`)
		return request(s, "POST", "/control/cd", body, client, directoryURN+"#Browse")
	}
	w := browse("0", "BrowseDirectChildren")
	body := html.UnescapeString(w.Body.String())
	if w.Code != 200 || !strings.Contains(body, "<TotalMatches>3</TotalMatches>") || !strings.Contains(body, "a&amp;b.mp3") || strings.Contains(body, "private") || strings.Contains(body, "secret") {
		t.Fatal(w.Code, body)
	}
	if w = browse("0", "BrowseMetadata"); w.Code != 200 || !strings.Contains(w.Body.String(), "作死Nas Media") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = browse("fLi4vZXRj", "BrowseDirectChildren"); w.Code != 500 {
		t.Fatal(w.Code)
	}
	url := func(p string) string { return "/media/" + s.id(s.share.Root+"/"+p) }
	for _, p := range []string{"secret.txt", ".hidden.mp4", "link.mp3", "private.mp4", "../a&b.mp3"} {
		if w = request(s, "GET", url(p), "", client, ""); w.Code != 404 {
			t.Fatal(p, w.Code)
		}
	}
	if w = request(s, "GET", url("a&b.mp3"), "", client, "bytes=2-6"); w.Code != 206 || w.Body.String() != "23456" || w.Header().Get("Content-Type") != "audio/mpeg" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(s, "HEAD", url("a&b.mp3"), "", client, ""); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal(w.Code)
	}
	if w = request(s, "GET", url("a&b.mp3"), "", client, "bytes=1-2,5-6"); w.Code != 416 {
		t.Fatal(w.Code)
	}
	g := s.share
	for _, client := range []string{"192.168.1.0", "192.168.1.255", "192.168.1.20", "198.51.100.2", "10.0.0.1"} {
		g.Clients = []string{client}
		if _, e := bindTo(g, c.interfaces()); e == nil {
			t.Fatal("invalid client", client)
		}
	}
	g = s.share
	g.User = "alice"
	if c.Configure(&g, c.Status().Revision) == nil {
		t.Fatal("admin should not be a media identity")
	}
	if !s.data.Snapshot().Pinned("/local/Media") {
		t.Fatal("unprotected root")
	}
	f, _, e := s.files.Read("tv", "/local/Media/a&b.mp3")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	reader := guarded{file: f, live: func() bool { return s.data.Snapshot().MediaCan(s.share.ID, "/local/Media/a&b.mp3", true) }, w: w}
	if e = c.Configure(nil, c.Status().Revision); e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadAll(&reader); e == nil {
		t.Fatal("already active stream not revoked")
	}
	if w = request(s, "GET", url("a&b.mp3"), "", client, ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
}
func TestSSDP(t *testing.T) {
	g := model.MediaGrant{Host: "192.168.1.20", ID: secure.Random(16)}
	query := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
	kinds, _ := search(g, []byte(query))
	if len(kinds) != 5 {
		t.Fatal(kinds)
	}
	for _, v := range kinds {
		for _, mode := range []string{"alive", "byebye", "reply"} {
			if !strings.Contains(string(announce(g, v, mode)), uuid(g)) {
				t.Fatal(mode, v)
			}
		}
	}
	for _, bad := range []string{strings.ReplaceAll(query, "MX: 1", "MX: 0"), strings.ReplaceAll(query, "ssdp:all", "unknown"), strings.ReplaceAll(query, "ssdp:discover", "xx"), query + "wrong", strings.Repeat("a", 2049)} {
		if v, _ := search(g, []byte(bad)); len(v) != 0 {
			t.Fatal(v)
		}
	}
}
