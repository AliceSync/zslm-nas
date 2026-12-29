package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	naslink "github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

func certificate(t testing.TB, client bool, hosts ...string) tls.Certificate {
	t.Helper()
	cert, key, e := protocol.SelfSigned(client, hosts...)
	if e != nil {
		t.Fatal(e)
	}
	c, e := tls.X509KeyPair(cert, key)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func privateDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}

type liveRelay struct {
	app           *App
	admin, public net.Listener
	site, panel   tls.Certificate
}

func start(t *testing.T) liveRelay { return startNamed(t, "") }
func startNamed(t *testing.T, siteName string) liveRelay {
	t.Helper()
	public, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	admin, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	site, panel := certificate(t, false, "127.0.0.1", "relay.test"), certificate(t, false, "localhost")
	_, port, _ := net.SplitHostPort(admin.Addr().String())
	publicName := public.Addr().String()
	if siteName != "" {
		_, p, _ := net.SplitHostPort(publicName)
		publicName = net.JoinHostPort(siteName, p)
	}
	app, e := New(privateDir(t), Config{Name: publicName, AdminName: net.JoinHostPort("localhost", port), Zone: "nas.test", Site: site, Panel: panel})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Serve(ctx, public, admin) }()
	t.Cleanup(func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(4 * time.Second):
			t.Error("relay did not close")
		}
		app.Close()
	})
	return liveRelay{app, admin, public, site, panel}
}
func alter(t testing.TB, s *Store, in Change) Issued {
	t.Helper()
	out, e := s.change("127.0.0.1", in)
	if e != nil {
		t.Fatal(in.Action, e)
	}
	return out
}

type testBridge struct {
	cert    tls.Certificate
	payload string
}

func (b testBridge) Begin(ctx context.Context, w naslink.Welcome) (net.Conn, error) { return nil, nil }
func (b testBridge) Open(ctx context.Context, w naslink.Welcome, ip string) (net.Conn, error) {
	if ip != "127.0.0.1" {
		return nil, naslink.ErrPolicy
	}
	a, c := net.Pipe()
	go func() {
		defer c.Close()
		servlet := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{b.cert}, MinVersion: tls.VersionTLS13})
		defer servlet.Close()
		servlet.SetDeadline(time.Now().Add(25 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(servlet))
		if err != nil || req.Host != w.Address {
			return
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, 300000))
		if err != nil {
			return
		}
		reply := b.payload + string(body)
		fmt.Fprintf(servlet, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(reply), reply)
		if req.URL.Path == "/wait" {
			var buf [1]byte
			servlet.Read(buf[:])
		}
	}()
	return a, nil
}

func through(public, url string, cert tls.Certificate) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	return &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", public)
	}}}
}
func roundtrip(c *http.Client, url, body, want string) error {
	r, e := c.Post(url+"/stream", "application/octet-stream", strings.NewReader(body))
	if e != nil {
		return e
	}
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	if e != nil || string(b) != want+body {
		return fmt.Errorf("got %d bytes, want %d, err=%v", len(b), len(want)+len(body), e)
	}
	return nil
}
func join(t *testing.T, relay liveRelay, name string) (Issued, naslink.Options, tls.Certificate) {
	t.Helper()
	return joinAt(t, relay, name, "")
}
func joinAt(t *testing.T, relay liveRelay, name, address string) (Issued, naslink.Options, tls.Certificate) {
	t.Helper()
	s := relay.app.store
	pair := alter(t, s, Change{Action: "create", Name: name, Address: address})
	addr := strings.TrimPrefix(pair.URL, "https://")
	h, _, _ := net.SplitHostPort(addr)
	web := certificate(t, false, h)
	opts := naslink.Options{
		Credentials: naslink.Credentials{Server: relay.public.Addr().String(), ID: pair.ID, Token: pair.Token, Pin: protocol.Fingerprint(relay.site.Leaf.Raw)},
		Device:      certificate(t, true), Endpoint: testBridge{web, name}}
	if e := opts.RunOnce(t.Context()); e != naslink.ErrPending {
		t.Fatalf("pending %v", e)
	}
	alter(t, s, Change{Action: "approve", ID: pair.ID, Key: protocol.KeyID(opts.Device.Leaf)})
	return pair, opts, web
}
func online(t *testing.T, opts naslink.Options) chan error {
	t.Helper()
	ready, done := make(chan naslink.Welcome, 1), make(chan error, 1)
	opts.Ready = func(w naslink.Welcome) { ready <- w }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { done <- opts.RunOnce(ctx) }()
	select {
	case <-ready:
	case e := <-done:
		t.Fatal(e)
	case <-time.After(6 * time.Second):
		t.Fatal("connect timeout")
	}
	return done
}

func TestTwoRelays(t *testing.T) {
	r := start(t)
	s := r.app.store
	pair, opts, web := join(t, r, "home")
	second, other, otherWeb := join(t, r, "studio")
	stopped := online(t, opts)
	online(t, other)
	if e := opts.RunOnce(t.Context()); e != naslink.ErrInUse {
		t.Fatal("duplicate", e)
	}
	stolen := opts
	stolen.Device = certificate(t, true)
	if e := stolen.RunOnce(t.Context()); e != naslink.ErrCredentials {
		t.Fatal("unbound key", e)
	}
	if e := roundtrip(through(r.public.Addr().String(), pair.URL, web), pair.URL, "one", "home"); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Go(func() {
			who, cred, cert := "home", pair, web
			if i%2 == 0 {
				who, cred, cert = "studio", second, otherWeb
			}
			c := through(r.public.Addr().String(), cred.URL, cert)
			if e := roundtrip(c, cred.URL, strings.Repeat("δ", 64000+i), who); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	standby := alter(t, s, Change{Action: "issue", ID: pair.ID})
	spare := opts
	spare.Credentials.Token = standby.Token
	if e := spare.RunOnce(t.Context()); e != naslink.ErrCredentials {
		t.Error("standby could connect", e)
	}
	alter(t, s, Change{Action: "revoke", ID: pair.ID, Token: standby.Token[:16]})
	if e := roundtrip(through(r.public.Addr().String(), pair.URL, web), pair.URL, "two", "home"); e != nil {
		t.Fatal("standby revoke", e)
	}
	alter(t, s, Change{Action: "revoke", ID: pair.ID, Token: pair.Token[:16]})
	select {
	case <-stopped:
	case <-time.After(4 * time.Second):
		t.Fatal("active session survived revocation")
	}
	if e := opts.RunOnce(t.Context()); e != naslink.ErrCredentials {
		t.Error(e)
	}
	if e := roundtrip(through(r.public.Addr().String(), pair.URL, web), pair.URL, "blocked", "home"); e == nil {
		t.Error("revoked route")
	}
	if e := roundtrip(through(r.public.Addr().String(), second.URL, otherWeb), second.URL, "ok", "studio"); e != nil {
		t.Fatal(e)
	}
}

func TestConcurrentLimits(t *testing.T) {
	dir := privateDir(t)
	s, e := Open(dir, "nas.test", "443")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e := Open(dir, "nas.test", "443"); e == nil {
		t.Fatal("two writers")
	}
	d := alter(t, s, Change{Action: "create", Name: "test"})
	var got atomic.Int32
	var group sync.WaitGroup
	for range 24 {
		group.Go(func() {
			if _, e := s.change("local", Change{Action: "issue", ID: d.ID}); e == nil {
				got.Add(1)
			}
		})
	}
	group.Wait()
	if got.Load() != 3 || len(s.db.Devices[d.ID].Tokens) != 4 {
		t.Fatal("issued", got.Load())
	}
	cert := certificate(t, true)
	key := protocol.KeyID(cert.Leaf)
	if _, status := s.claim(&transport{}, d.ID, d.Token, key); status != 202 {
		t.Fatal(status)
	}
	alter(t, s, Change{Action: "approve", ID: d.ID, Key: key})
	got.Store(0)
	for range 100 {
		group.Go(func() {
			raw, c := net.Pipe()
			defer c.Close()
			if _, code := s.claim(&transport{raw: raw}, d.ID, d.Token, key); code == 200 {
				got.Add(1)
			} else {
				raw.Close()
			}
		})
	}
	group.Wait()
	if got.Load() != 1 {
		t.Fatal(got.Load())
	}
	old := s.online[d.ID]
	next := s.db.Devices[d.ID].Tokens[1]
	alter(t, s, Change{Action: "rotate", ID: d.ID, Token: next.ID})
	if old.ctx.Err() == nil || len(s.online) != 0 {
		t.Fatal("old link remained open")
	}
	s.Close()
	db, err := os.ReadFile(s.path)
	if err != nil || strings.Contains(string(db), d.Token[17:]) {
		t.Fatal("plaintext persisted", err)
	}
	recovered, e := Open(dir, "nas.test", "443")
	if e != nil {
		t.Fatal(e)
	}
	defer recovered.Close()
	if _, status := recovered.claim(&transport{}, d.ID, d.Token, key); status != 403 {
		t.Fatal("replayed old token")
	}
}

func TestPin(t *testing.T) {
	r := start(t)
	p, opts, _ := join(t, r, "home")
	bad := opts
	bad.Credentials.Pin = strings.Repeat("0", 64)
	if err := bad.RunOnce(t.Context()); err != naslink.ErrTrust {
		t.Fatal("wrong fingerprint", err)
	}
	_, port, _ := net.SplitHostPort(r.public.Addr().String())
	bad = opts
	bad.Credentials.Server = "other.test:" + port
	bad.Network = netcfg.Profile{Hosts: map[string][]string{"other.test": {"127.0.0.1"}}}
	// The SNI router may close the stream before sending any certificate.
	if err := bad.RunOnce(t.Context()); err != naslink.ErrTrust && err != naslink.ErrConnection {
		t.Fatal("wrong name", err)
	}
	bad.Credentials.Server = "relay.test:" + port
	bad.Network = netcfg.Profile{Hosts: map[string][]string{"relay.test": {"127.0.0.1"}}}
	online(t, bad)
	alter(t, r.app.store, Change{Action: "pause", ID: p.ID})
}

func TestDedicatedIPIsLocalAndDoesNotNeedSNI(t *testing.T) {
	r := startNamed(t, "relay.test")
	s := r.app.store
	portalOrigin := "https://" + r.app.cfg.Name
	portalClient := through(r.public.Addr().String(), portalOrigin, r.site)
	// Wait for the real listener to bind its set of allowed IP routes.
	res, err := portalClient.Get(portalOrigin + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	if _, e := s.change("local", Change{Action: "create", Name: "off-host", Address: "192.0.2.182"}); e == nil {
		t.Fatal("registered IP outside public listener")
	}
	pair, opts, cert := joinAt(t, r, "dedicated", "127.0.0.1")
	if _, e := s.change("local", Change{Action: "create", Name: "duplicate", Address: "127.0.0.1"}); e == nil {
		t.Fatal("reused IP")
	}
	online(t, opts)
	if e := roundtrip(through(r.public.Addr().String(), pair.URL, cert), pair.URL, "hello", "dedicated"); e != nil {
		t.Fatal("dedicated IP routing", e)
	}
	s.mu.Lock()
	access := s.db.Devices[pair.ID].Access
	s.mu.Unlock()
	req, e := http.NewRequest("POST", portalOrigin+"/open", strings.NewReader(`{"access":"`+access+`"}`))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Origin", portalOrigin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZSLM-NAS", "1")
	res, e = portalClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	if e != nil || res.StatusCode != 200 || !strings.Contains(string(b), pair.URL+"/_relay/enter") {
		t.Fatal("portal route", e, res.StatusCode, string(b))
	}
	alter(t, s, Change{Action: "delete", ID: pair.ID})
	if _, e := s.change("local", Change{Action: "create", Name: "recycled", Address: "127.0.0.1"}); e == nil {
		t.Fatal("reused retired IP")
	}
}

func TestTunnelRejectsOtherTLSProfilesBeforeEnrollment(t *testing.T) {
	r := start(t)
	s := r.app.store
	pair := alter(t, s, Change{Action: "create", Name: "handshake"})
	device := certificate(t, true)
	ca := x509.NewCertPool()
	ca.AddCert(r.site.Leaf)
	base := &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2", protocol.Marker}, Certificates: []tls.Certificate{device}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	attempt := func(c *tls.Config) int {
		tr := &http.Transport{TLSClientConfig: c, ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		client := http.Client{Transport: tr, Timeout: 4 * time.Second}
		req, e := http.NewRequest("POST", "https://"+r.public.Addr().String()+protocol.Control, nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+pair.Token)
		req.Header.Set("X-Client", pair.ID)
		resp, e := client.Do(req)
		if e != nil {
			return 0
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	for _, change := range []func(*tls.Config){
		func(c *tls.Config) { c.Certificates = nil },
		func(c *tls.Config) { c.Certificates = []tls.Certificate{certificate(t, false, "wrong.test")} },
		func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} },
		func(c *tls.Config) {
			c.CurvePreferences = []tls.CurveID{tls.X25519}
			c.MinVersion = tls.VersionTLS12
			c.MaxVersion = tls.VersionTLS12
		},
		func(c *tls.Config) { c.NextProtos = []string{"h2"} },
	} {
		cfg := base.Clone()
		change(cfg)
		want := 0
		// Without the marker this is a portal request, subject to ordinary browser checks.
		if len(cfg.NextProtos) == 1 {
			want = http.StatusForbidden
		}
		if got := attempt(cfg); got != want {
			t.Fatal("unexpected handshake outcome", got)
		}
		s.mu.Lock()
		candidates := len(s.candidates)
		s.mu.Unlock()
		if candidates != 0 {
			t.Fatal("client requested approval without the negotiated TLS profile")
		}
	}
	if got := attempt(base); got != 202 {
		t.Fatal("supported session failed", got)
	}
	s.mu.Lock()
	key := s.candidates[pair.ID].Key
	s.mu.Unlock()
	if key != protocol.KeyID(device.Leaf) {
		t.Fatal("unexpected client identity")
	}
}

func TestMixedTokensAndLateClose(t *testing.T) {
	s, e := Open(privateDir(t), "nas.test", "443")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	issue := alter(t, s, Change{Action: "create", Name: "sole owner"})
	tokens := []string{issue.Token}
	for range 3 {
		tokens = append(tokens, alter(t, s, Change{Action: "issue", ID: issue.ID}).Token)
	}
	key := protocol.KeyID(certificate(t, true).Leaf)
	if _, code := s.claim(&transport{}, issue.ID, issue.Token, key); code != 202 {
		t.Fatal(code)
	}
	alter(t, s, Change{Action: "approve", ID: issue.ID, Key: key})
	var accepted atomic.Int32
	var wg sync.WaitGroup
	ready := make(chan struct{})
	for i := range 100 {
		wg.Go(func() {
			raw, peer := net.Pipe()
			defer peer.Close()
			token := tokens[i%4]
			<-ready
			if _, code := s.claim(&transport{raw: raw}, issue.ID, token, key); code == 200 {
				if token != issue.Token {
					t.Error("standby claimed the connection")
				}
				accepted.Add(1)
			} else {
				raw.Close()
				if i%4 != 0 && code != 403 {
					t.Error("standby not rejected", code)
				}
			}
		})
	}
	close(ready)
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatal("active tunnels", accepted.Load())
	}
	old := s.online[issue.ID]
	alter(t, s, Change{Action: "rotate", ID: issue.ID, Token: tokens[1][:16]})
	c, other := net.Pipe()
	defer other.Close()
	current, code := s.claim(&transport{raw: c}, issue.ID, tokens[1], key)
	if code != 200 {
		t.Fatal(code)
	}
	s.drop(old)
	if s.online[issue.ID] != current || current.ctx.Err() != nil || old.ctx.Err() == nil {
		t.Fatal("late cleanup detached a new connection")
	}
}

// The proxy is local, knows exactly one upstream, and never terminates TLS.
// Count CONNECTs here so a second tunnel cannot hide behind a second client.
func TestOneTunnelThroughProxy(t *testing.T) {
	r := startNamed(t, "relay.test")
	pair, opts, web := join(t, r, "office")
	opts.Credentials.Server = r.app.cfg.Name
	var attempts atomic.Int32
	var blocked atomic.Bool
	connections := make(chan net.Conn, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		attempts.Add(1)
		if req.Method != http.MethodConnect || req.Host != r.app.cfg.Name ||
			req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("reader:local-test")) ||
			req.Header.Get("Authorization") != "" || req.Header.Get("X-Client") != "" {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		up, err := net.DialTimeout("tcp", r.public.Addr().String(), 3*time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer up.Close()
		down, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer down.Close()
		io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n")
		select {
		case connections <- down:
		case <-t.Context().Done():
			return
		}
		// Split the TCP writes even in the middle of the TLS record header.
		for _, n := range []int64{1, 2, 1, 5, 8, 11} {
			if _, err := io.CopyN(up, buf, n); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
		go func() {
			defer up.Close()
			io.Copy(up, buf)
		}()
		data := make([]byte, 16384)
		for {
			n, err := up.Read(data)
			if n != 0 && !blocked.Load() {
				if _, e := down.Write(data[:n]); e != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(proxy.Close)
	opts.Network = netcfg.Profile{Required: true, Proxy: proxy.URL, User: "reader", Password: "local-test", CloudProxyDNS: true}
	client := through(r.public.Addr().String(), pair.URL, web)
	s := r.app.store
	for i := int32(1); i <= 2; i++ {
		done := online(t, opts)
		var proxyConn net.Conn
		select {
		case proxyConn = <-connections:
		default:
			t.Fatal("no CONNECT")
		}
		t.Cleanup(func() { proxyConn.Close() })
		// Leave one TLS visitor idle while independent POSTs share the wire.
		host, _, _ := net.SplitHostPort(strings.TrimPrefix(pair.URL, "https://"))
		roots := x509.NewCertPool()
		roots.AddCert(web.Leaf)
		idle, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", r.public.Addr().String(), &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { idle.Close() })
		for n := 0; n < 8; n++ {
			if e := roundtrip(client, pair.URL, strings.Repeat("x", 32768), "office"); e != nil {
				t.Fatal(e)
			}
		}
		if attempts.Load() != i {
			t.Fatal("unexpected CONNECT count", attempts.Load())
		}
		limit := 5 * time.Second
		if i == 1 && os.Getenv("ZSLM_NAS_SLOW_NETWORK_TEST") == "1" {
			// Exercise the real heartbeat timer without changing production constants.
			blocked.Store(true)
			limit = protocol.Timeout + 10*time.Second
		} else {
			proxyConn.Close()
		}
		select {
		case err := <-done:
			if err != naslink.ErrConnection {
				t.Fatal("unexpected outage result", err)
			}
		case <-time.After(limit):
			t.Fatal("client did not release the tunnel after proxy outage")
		}
		blocked.Store(false)
		if err := idle.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var one [1]byte
		if _, err := idle.Read(one[:]); err == nil || os.IsTimeout(err) {
			t.Fatal("stale visitor", err)
		}
		end := time.Now().Add(3 * time.Second)
		for {
			s.mu.Lock()
			released := len(s.online) == 0 && len(s.byName) == 0
			s.mu.Unlock()
			if released {
				break
			}
			if time.Now().After(end) {
				t.Fatal("stale relay lease")
			}
			time.Sleep(time.Millisecond)
		}
	}
	opts.Network.Password = "wrong"
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := opts.RunOnce(ctx); err != netcfg.ErrConnect || attempts.Load() != 3 {
		t.Fatal("rejected proxy must fail closed", err, attempts.Load())
	}
}

// Shutdown sends HTTP/2 GOAWAY while the control stream and both idle data
// streams are still open. Their continued heartbeats cannot validate the
// ability to accept a new stream.
func TestIdleTunnelDrainsOnGoAway(t *testing.T) {
	r := start(t)
	s := r.app.store
	pair, opts, _ := join(t, r, "drain")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(s.tunnel))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{r.site},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, ClientAuth: tls.RequireAnyClientCert,
	}
	var connects atomic.Int32
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		connects.Add(1)
		return context.WithValue(ctx, connKey{}, &transport{raw: c.(*tls.Conn).NetConn()})
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	opts.Credentials.Server = srv.Listener.Addr().String()
	done := online(t, opts)
	end := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		l := s.online[pair.ID]
		ready := l != nil && l.streams.Load() == 2
		s.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(end) {
			t.Fatal("idle streams not ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := srv.Config.Shutdown(ctx); err != nil {
		t.Fatal("idle tunnel prevented graceful shutdown", err)
	}
	select {
	case err := <-done:
		if err != naslink.ErrConnection || connects.Load() != 1 {
			t.Fatal("unexpected connection replay", err, connects.Load())
		}
	case <-ctx.Done():
		t.Fatal("idle client did not leave the draining connection")
	}
}

func TestFullTunnelKeepsServing(t *testing.T) {
	r := start(t)
	pair, opts, web := join(t, r, "full")
	done := online(t, opts)
	s := r.app.store
	s.mu.Lock()
	original := s.online[pair.ID]
	s.mu.Unlock()
	if original == nil {
		t.Fatal("no connected device")
	}
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(pair.URL, "https://"))
	roots := x509.NewCertPool()
	roots.AddCert(web.Leaf)
	open := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 6 * time.Second}, "tcp", r.public.Addr().String(), &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13})
	}
	all := make([]*tls.Conn, protocol.MaxStreams)
	var group sync.WaitGroup
	for i := range all {
		group.Go(func() {
			c, err := open()
			if err != nil {
				t.Error("visitor", i, err)
				return
			}
			all[i] = c
			t.Cleanup(func() { c.Close() })
		})
	}
	group.Wait()
	if t.Failed() {
		return
	}
	if original.flows.Load() != protocol.MaxStreams {
		t.Fatal("missing active streams", original.flows.Load())
	}
	if extra, err := open(); err == nil {
		extra.Close()
		t.Fatal("exceeded per-device stream limit")
	}
	// Keep every visitor open for longer than two drain checks.
	select {
	case err := <-done:
		t.Fatal("busy tunnel treated as draining", err)
	case <-time.After(2400 * time.Millisecond):
	}
	all[0].Close()
	end := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		same := s.online[pair.ID] == original
		ready := len(original.clients) < protocol.MaxStreams
		s.mu.Unlock()
		if !same {
			t.Fatal("lost the original connection")
		}
		if ready {
			break
		}
		if time.Now().After(end) {
			t.Fatal("slot not released")
		}
		time.Sleep(time.Millisecond)
	}
	if err := roundtrip(through(r.public.Addr().String(), pair.URL, web), pair.URL, "again", "full"); err != nil {
		t.Fatal(err)
	}
}
