package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/cloud/server"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
)

func totpNow(secret string) string { return totpAt(secret, time.Now()) }
func totpAt(secret string, now time.Time) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	m := hmac.New(sha1.New, key)
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(now.Unix()/30)))
	mac := m.Sum(nil)
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(mac[mac[len(mac)-1]&15:])&0x7fffffff)%1000000)
}

func testPortal(t *testing.T, hostName string) (net.Listener, tls.Certificate) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	pem, key, e := protocol.SelfSigned(false, hostName)
	if e != nil {
		t.Fatal(e)
	}
	pair, e := tls.X509KeyPair(pem, key)
	if e != nil {
		t.Fatal(e)
	}
	return l, pair
}
func trustedBrowser(t *testing.T, listen, base string, cert tls.Certificate) *browser {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", listen)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &browser{t: t, base: base, client: &http.Client{Transport: tr, Jar: jar, Timeout: 9 * time.Second}}
}
func waitFor(t *testing.T, check func() bool) {
	t.Helper()
	limit := time.Now().Add(12 * time.Second)
	for time.Now().Before(limit) {
		if check() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal("state did not converge")
}

// Exercises all three services using real Linux peer credentials, mTLS, an
// inner browser HTTPS session and HTTP/2 streams. No external DNS or ports.
func TestSelfHostedLifecycle(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "zslm-nas-flow-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	public, cert := testPortal(t, "127.0.0.1")
	admin, panel := testPortal(t, "localhost")
	_, port, _ := net.SplitHostPort(admin.Addr().String())
	adminName := "localhost:" + port
	relay, err := server.New(filepath.Join(dir, "server"), server.Config{Name: public.Addr().String(), AdminName: adminName, Zone: "nas.test", Site: cert, Panel: panel})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- relay.Serve(ctx, public, admin) }()
	t.Cleanup(func() {
		cancel()
		if e := <-stopped; e != nil {
			t.Error(e)
		}
		relay.Close()
	})
	front := trustedBrowser(t, public.Addr().String(), "https://"+public.Addr().String(), cert)
	manager := trustedBrowser(t, admin.Addr().String(), "https://"+adminName, panel)
	front.call(404, "GET", "/api", nil)
	manager.call(403, "POST", "/api", map[string]string{"action": "setup"}, "Origin", "https://other.test")
	mg := func(payload map[string]any) map[string]any {
		if payload == nil {
			return parse(t, manager.call(200, "GET", "/api", nil))
		}
		payload["password"] = testPW
		return parse(t, manager.call(200, "POST", "/api", payload, "Origin", manager.base))
	}
	seed := mg(nil)["secret"].(string)
	mg(map[string]any{"action": "setup", "name": "operator", "code": totpNow(seed)})
	manager.csrf = mg(nil)["csrf"].(string)
	pair := mg(map[string]any{"action": "create", "name": "家庭"})
	id, token := pair["id"].(string), pair["token"].(string)
	if strings.Contains(string(manager.call(200, "GET", "/api", nil)), token) {
		t.Fatal("token leaked through status")
	}
	nasVol := filepath.Join(dir, "volumes")
	if e := os.MkdirAll(filepath.Join(nasVol, "local/data"), 0700); e != nil {
		t.Fatal(e)
	}
	control := link.Socket{Path: filepath.Join(dir, "control.sock"), UID: os.Getuid()}
	ingress := link.Socket{Path: filepath.Join(dir, "gate.sock"), UID: os.Getuid()}
	s, err := New(Config{Dir: filepath.Join(dir, "web"), Volumes: nasVol, Host: host.NewDemo(nasVol), Link: &control, Ingress: ingress.Path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	internal := httptest.NewTLSServer(s)
	t.Cleanup(internal.Close)
	lan := makeBrowser(t, internal)
	// Setup must never be exposed through the private ingress.
	if _, e := ingress.Network(ctx); e == nil {
		t.Fatal("attached uninitialized NAS")
	}
	lan.csrf = parse(t, lan.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))["csrf"].(string)
	linkDir := filepath.Join(dir, "link")
	if err = os.Mkdir(linkDir, 0700); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- link.Run(ctx, linkDir, control.Path, ingress) }()
	t.Cleanup(func() {
		cancel()
		if e := <-finished; e != nil {
			t.Error(e)
		}
	})
	waitFor(t, func() bool { _, e := os.Stat(control.Path); return e == nil })
	wrong := control
	wrong.UID++
	if _, e := wrong.Command(ctx, link.Command{Action: "status"}); e == nil {
		t.Fatal("connector peer not checked")
	}
	bad, _ := local.Dial(ctx, ingress.Path)
	if bad != nil {
		bad.Close()
	}
	action := func(command map[string]any, more map[string]any) map[string]any {
		if command == nil {
			return parse(t, lan.call(200, "GET", "/api/remote", nil))
		}
		params := map[string]any{"command": command}
		for k, v := range more {
			params[k] = v
		}
		return parse(t, lan.call(200, "POST", "/api/remote", params))
	}
	state := func() map[string]any { return action(nil, nil)["link"].(map[string]any) }
	action(map[string]any{"action": "bind", "server": public.Addr().String(), "id": id, "token": token, "pin": protocol.Fingerprint(cert.Leaf.Raw)}, nil)
	waitFor(t, func() bool { return state()["state"] == "pending" })
	mg(map[string]any{"action": "approve", "id": id, "key": state()["deviceKey"]})
	action(map[string]any{"action": "start"}, nil)
	waitFor(t, func() bool { return state()["state"] == "confirm" })
	address := state()["address"].(string)
	out := parse(t, front.call(200, "POST", "/open", map[string]any{"access": state()["access"]}, "Origin", front.base))
	if out["url"] != pair["url"].(string)+"/_relay/enter" {
		t.Fatal("portal routed elsewhere", out)
	}
	front.call(400, "POST", "/open", map[string]string{"access": "https://evil.test"}, "Origin", front.base)
	action(map[string]any{"action": "authorize"}, map[string]any{"address": address})
	waitFor(t, func() bool { return state()["state"] == "online" })
	s.relay.mu.Lock()
	inner, e := s.relay.policy.certificate()
	s.relay.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	exported := lan.call(200, "GET", "/api/remote?view=certificate", nil)
	block, rest := pem.Decode(exported)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || string(block.Bytes) != string(inner.Leaf.Raw) {
		t.Fatal("certificate download did not return only the leaf")
	}
	remote := trustedBrowser(t, public.Addr().String(), pair["url"].(string), inner)
	remote.call(200, "GET", "/_relay/enter", nil, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate")
	remote.call(403, "GET", "/_relay/enter", nil, "Sec-Fetch-Dest", "iframe", "Sec-Fetch-Mode", "navigate")
	remote.call(403, "GET", "/_relay/enter?redirect=https://example.test", nil)
	remote.call(403, "POST", "/api/setup", credential{User: "root"})
	remote.call(401, "GET", "/api/overview", nil, "X-Remote-User", "tester", "X-Forwarded-For", "127.0.0.1")
	remote.call(403, "GET", "/api/session", nil, "Origin", "https://other.test")
	remote.call(403, "PROPFIND", "/dav/", nil)
	remote.call(401, "POST", "/api/login", credential{User: "tester", Password: "wrong"})
	remote.csrf = parse(t, remote.call(200, "POST", "/api/login", credential{User: "tester", Password: testPW}, "Origin", remote.base))["csrf"].(string)
	remote.call(403, "GET", "/api/remote", nil)
	remote.call(403, "GET", "/api/remote?view=certificate", nil)
	for _, op := range []string{"docker", "swap", "firewall", "interfaces", "ups"} {
		remote.call(403, "GET", "/api/host?op="+op, nil)
		remote.call(403, "POST", "/api/host", map[string]any{"request": map[string]string{"op": op, "action": "start"}})
	}
	for _, route := range []string{"/api/shares?protocol=webdav", "/api/media", "/api/sftp"} {
		remote.call(403, "GET", route, nil)
		remote.call(403, "POST", strings.Split(route, "?")[0], map[string]any{"action": "delete"})
	}
	stateInfo := parse(t, remote.call(200, "GET", "/api/session", nil))
	if stateInfo["remote"] != true || !strings.Contains(stateInfo["transport"].(string), "TLS 1.3") {
		t.Fatal("missing browser transport identity")
	}
	remote.call(403, "POST", "/api/console", map[string]string{"kind": "ssh"})
	remote.call(403, "POST", "/api/console", map[string]string{"kind": "vnc"})
	remote.call(403, "POST", "/api/files", map[string]string{"action": "mkdir", "path": "/local/bad"}, "X-CSRF-Token", "")
	body := strings.Repeat("01234567", 512*1024)
	remote.call(200, "PUT", "/api/files?path=/local/large.bin", body)
	if string(remote.call(206, "GET", "/api/content?path=/local/large.bin", nil, "Range", "bytes=2040-3099")) != body[2040:3100] {
		t.Fatal("bad range")
	}
	if string(remote.call(200, "GET", "/api/content?path=/local/large.bin", nil)) != body {
		t.Fatal("large response changed")
	}
	// A relay never grants a member access to a volume or a host action.
	change := func(data map[string]any) {
		data["revision"] = s.store.Snapshot().Revision

		lan.call(200, "POST", "/api/policy", data)
	}
	change(map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW})
	member := trustedBrowser(t, public.Addr().String(), remote.base, inner)
	login := credential{User: "reader", Password: testPW}
	member.csrf = parse(t, member.call(200, "POST", "/api/login", login))["csrf"].(string)
	member.call(403, "GET", "/api/system", nil)
	member.call(403, "GET", "/api/host?op=inventory", nil)
	member.call(403, "GET", "/api/content?path=/local/large.bin", nil)
	change(map[string]any{"action": "rule", "rule": model.Rule{Path: "/local", Subject: "user:reader", Allow: model.Browse | model.Read}})
	member.call(200, "GET", "/api/files?path=/local", nil)
	if got := member.call(206, "GET", "/api/content?path=/local/large.bin", nil, "Range", "bytes=5-39"); string(got) != body[5:40] {
		t.Fatal("member range mismatch")
	}
	member.call(403, "PUT", "/api/files?path=/local/read-only", "no")
	secret := parse(t, member.call(200, "POST", "/api/account", map[string]string{"action": "prepareMFA"}))["secret"].(string)
	member.call(200, "POST", "/api/account", map[string]string{"action": "enableMFA", "otp": totpNow(secret)})
	member2 := trustedBrowser(t, public.Addr().String(), remote.base, inner)
	if parse(t, member2.call(200, "POST", "/api/login", login))["needOTP"] != true {
		t.Fatal("missing relay OTP challenge")
	}
	member2.call(401, "GET", "/api/overview", nil)
	login.OTP = totpAt(secret, time.Now().Add(30*time.Second))
	member2.call(200, "POST", "/api/login", login)
	member2.call(401, "POST", "/api/login", login)
	member2.call(200, "GET", "/api/overview", nil)
	change(map[string]any{"action": "updateUser", "name": "reader", "role": "member", "disabled": true})
	member2.call(401, "GET", "/api/overview", nil)
	parsed, _ := url.Parse(remote.base)
	old := remote.client.Jar.Cookies(parsed)
	isolated := makeBrowser(t, internal)
	target, _ := url.Parse(isolated.base)
	isolated.client.Jar.SetCookies(target, old)
	isolated.call(401, "GET", "/api/overview", nil)
	standby := mg(map[string]any{"action": "issue", "id": id})["token"].(string)
	action(map[string]any{"action": "stage", "token": standby}, nil)
	remote.call(200, "GET", "/api/overview", nil)
	mg(map[string]any{"action": "rotate", "id": id, "token": standby[:16]})
	waitFor(t, func() bool { return action(nil, nil)["active"] == false })
	action(map[string]any{"action": "switch"}, nil)
	waitFor(t, func() bool { return state()["state"] == "online" })
	remote.call(401, "GET", "/api/overview", nil)
	lan.call(200, "GET", "/api/overview", nil)
	// Enabling the relay feature still requires separate share credentials.
	action(map[string]any{"action": "authorize"}, map[string]any{"address": address, "features": switches{DAV: true}})
	waitFor(t, func() bool { return state()["state"] == "online" })
	dav := trustedBrowser(t, public.Addr().String(), remote.base, inner)
	dav.call(401, "GET", "/dav/shared/large.bin", nil)
	lan.call(200, "POST", "/api/files", map[string]any{"action": "mkdir", "path": "/local/shared"})
	lan.call(200, "POST", "/api/files", map[string]any{"action": "copy", "path": "/local/large.bin", "to": "/local/shared/large.bin"})
	dav.dav, _ = addDAV(t, lan, "shared", "/local/shared", "read")
	dav.davLogin = "zs_shared"
	dav.call(404, "GET", "/dav/shared/local/large.bin", nil)
	if got := dav.call(206, "GET", "/dav/shared/large.bin", nil, "Range", "bytes=7-28"); string(got) != body[7:29] {
		t.Fatal("remote DAV bytes")
	}
	mg(map[string]any{"action": "revoke", "id": id, "token": standby[:16]})
	waitFor(t, func() bool { return action(nil, nil)["active"] == false })
	lan.call(200, "GET", "/api/overview", nil)
	action(map[string]any{"action": "forget"}, nil)
	if state()["id"] != "" {
		t.Fatal("forget failed")
	}
}
