package netcfg

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func profile(t *testing.T, p Profile) Profile {
	t.Helper()
	q, e := p.Normalized()
	if e != nil {
		t.Fatal(e)
	}
	return q
}
func TestValidate(t *testing.T) {
	for _, p := range []Profile{
		{DNS: "doh", Resolvers: []string{"https://bad.test/dns-query"}},
		{DNS: "doh", Resolvers: []string{"http://192.0.2.1/dns-query"}},
		{DNS: "doh", Resolvers: []string{"https://192.0.2.1/dns-query"}, DoHProxy: true, Proxy: "https://p.test:8443"},
		{DNS: "manual", Resolvers: []string{"udp://127.0.0.53:53"}},
		{DNS: "manual", Resolvers: []string{"https://1.2.3.4/dns-query"}},
		{DNS: "manual", Resolvers: []string{"udp://1.2.3.4:0001"}},
		{Proxy: "http://p.test:80", User: "u:b", Password: "123"},
		{Proxy: "http://p.test:80", User: "u", Password: "bad\r\na"},
		{Proxy: "socks5://s.test:1", Required: true, APTDirect: true},
		{Proxy: "socks5://s.test:1", Required: true, CloudDirect: true},
		{Hosts: map[string][]string{"Not.Valid\n": {"10.0.0.1"}}},
		{Hosts: map[string][]string{"LoCalHost": {"10.0.0.1"}}},
		{Hosts: map[string][]string{"EX.test": {"10.0.0.1"}, "ex.test": {"10.0.0.1"}}},
		{Proxy: "http://127.0.0.1:99", Bypass: []string{"0.0.0.0/0"}},
	} {
		if _, err := p.Normalized(); err == nil {
			t.Errorf("accepted %#v", p)
		}
	}
	p := profile(t, Profile{Hosts: map[string][]string{"Home.Example": {"192.0.2.2", "::1"}}, Proxy: "http://10.2.3.4:8080", Bypass: []string{"10.1.0.0/16", "Home.Example"}})
	addrs, e := p.Lookup(t.Context(), "ip", "home.example.")
	if e != nil || len(addrs) != 2 || !p.bypass("10.1.9.8") || p.bypass("10.2.3.4") || !p.bypass("home.example") {
		t.Fatal(e, addrs)
	}
	p = profile(t, Profile{DNS: "manual", Resolvers: []string{"192.0.2.2", "tcp://[2001:db8::5]:5053"}})
	if !slices.Equal(p.Resolvers, []string{"udp://192.0.2.2:53", "tcp://[2001:db8::5]:5053"}) {
		t.Fatal(p.Resolvers)
	}
}

func serveDNS(t *testing.T, p Profile) string {
	t.Helper()
	stub, e := NewStub(p)
	if e != nil {
		t.Fatal(e)
	}
	tcp, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	udp, e := net.ListenPacket("udp4", tcp.Addr().String())
	if e != nil {
		tcp.Close()
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- stub.Serve(ctx, udp, tcp) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return tcp.Addr().String()
}

func TestDNSStubAndProxyOnlyDoH(t *testing.T) {
	var queries, connections atomic.Int32
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("bad DoH request")
		}
		b, _ := io.ReadAll(r.Body)
		name, typ, end, ok := question(b)
		if !ok || name != "foo.test" {
			t.Error("unexpected DNS name", name)
			return
		}
		queries.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(staticReply(b, end, typ, []string{"192.0.2.20", "2001:db8::20"}))
	}))
	defer backend.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != backend.Listener.Addr().String() || r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("fred:secret")) {
			t.Error("proxy policy")
			w.WriteHeader(407)
			return
		}
		connections.Add(1)
		c, err := net.DialTimeout("tcp", backend.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		u, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer u.Close()
		io.WriteString(u, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(c, u)
		io.Copy(u, c)
	}))
	defer proxy.Close()
	roots := x509.NewCertPool()
	roots.AddCert(backend.Certificate())
	p := profile(t, Profile{DNS: "doh", Resolvers: []string{backend.URL + "/dns-query"}, Proxy: proxy.URL, User: "fred", Password: "secret", DoHProxy: true, Required: true, trust: roots, Hosts: map[string][]string{"fixed.test": {"192.0.2.1"}}})
	addr := serveDNS(t, p)
	for _, proto := range []string{"udp://", "tcp://"} {
		local := profile(t, Profile{DNS: "manual", Resolvers: []string{proto + addr}})
		got, e := local.Lookup(t.Context(), "ip", "foo.test.")
		if e != nil || len(got) != 2 || got[0].String() != "192.0.2.20" || got[1].String() != "2001:db8::20" {
			t.Fatal(got, e)
		}
		got, e = local.Lookup(t.Context(), "ip", "fixed.test")
		if e != nil || len(got) != 1 || got[0].String() != "192.0.2.1" {
			t.Fatal(got, e)
		}
	}
	if queries.Load() != 2 || connections.Load() != 2 {
		t.Fatal("cache or proxy ignored", queries.Load(), connections.Load())
	}
	p.trust = x509.NewCertPool()
	if _, err := p.Lookup(t.Context(), "ip4", "foo.test"); err == nil {
		t.Fatal("accepted untrusted DoH")
	}
	p.trust = roots
	p.Proxy = "http://127.0.0.1:1"
	if _, err := p.Lookup(t.Context(), "ip4", "foo.test"); err == nil || queries.Load() != 2 {
		t.Fatal("fell back to direct")
	}
	if _, err := p.Dial(t.Context(), backend.Listener.Addr().String(), false, false); err != ErrPolicy {
		t.Fatal("ignored forced proxy", err)
	}
}

func TestSOCKSWithAuth(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	for _, remoteDNS := range []bool{false, true} {
		ok := make(chan bool, 1)
		go func() {
			valid := false
			defer func() { ok <- valid }()
			c, e := l.Accept()
			if e != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(time.Second * 3))
			rd := bufio.NewReader(c)
			expect := func(want []byte) bool {
				got := make([]byte, len(want))
				_, e := io.ReadFull(rd, got)
				return e == nil && bytes.Equal(got, want)
			}
			if !expect([]byte{5, 1, 2}) {
				return
			}
			c.Write([]byte{5, 2})
			if !expect([]byte{1, 1, 'u', 1, 'p'}) {
				return
			}
			c.Write([]byte{1, 0})
			target := []byte{5, 1, 0, 1, 192, 0, 2, 9, 1, 187}
			if remoteDNS {
				target = append(append([]byte{5, 1, 0, 3, 6}, "a.test"...), 1, 187)
			}
			if !expect(target) {
				return
			}
			c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
			valid = true
		}()
		p := Profile{Proxy: "socks5://" + l.Addr().String(), User: "u", Password: "p", CloudProxyDNS: remoteDNS}
		if !remoteDNS {
			p.Hosts = map[string][]string{"a.test": {"192.0.2.9"}}
		}
		p = profile(t, p)
		c, e := p.CloudDial(t.Context(), "a.test:443")
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
		if !<-ok {
			t.Fatal("SOCKS request incorrect")
		}
	}
}
func TestDNSValidation(t *testing.T) {
	q := makeQuery("example.org", dnsA)
	b := staticReply(q, len(q), dnsA, []string{"203.0.113.2"})
	ips, _, e := parseAnswers(b)
	if e != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("203.0.113.2") {
		t.Fatal(e)
	}
	b[1]++
	if sameReply(q, b) {
		t.Fatal("mismatched reply accepted")
	}
	b[len(q)+1] = byte(len(q))
	if _, _, e := parseAnswers(b); e == nil {
		t.Fatal("loop accepted")
	}
	for i := 0; i < len(b); i++ {
		_, _, _ = parseAnswers(b[:i])
		_, _ = inspect(b[:i], time.Now())
	}
	if _, _, ok := readName([]byte(strings.Repeat("A", 300)), 12); ok {
		t.Fatal("bad name")
	}
}

func TestTruncatedPacketRetriesTCP(t *testing.T) {
	tcp, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	udp, e := net.ListenPacket("udp4", tcp.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	go func() {
		var b [4096]byte
		n, addr, err := udp.ReadFrom(b[:])
		if err != nil {
			return
		}
		resp := shortReply(b[:n], n, 0)
		resp[2] |= 2
		udp.WriteTo(resp, addr)
	}()
	go func() {
		c, e := tcp.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		q, err := readFrame(c, 4096)
		if err != nil {
			return
		}
		resp := staticReply(q, len(q), dnsA, []string{"192.0.2.27"})
		c.Write(append(order.AppendUint16(nil, uint16(len(resp))), resp...))
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	p := profile(t, Profile{DNS: "manual", Resolvers: []string{"udp://" + tcp.Addr().String()}})
	got, err := p.Lookup(ctx, "ip4", "truncated.test")
	if err != nil || len(got) != 1 || got[0].String() != "192.0.2.27" {
		t.Fatal("TCP retry", got, err)
	}
}

func TestBrokerRequiresLocalPeerAndAllPublicAnswers(t *testing.T) {
	// The fake authenticated upstream never opens any outbound connection.
	// Use an ordinary public IP only as a value in the CONNECT request.
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "93.184.216.34:443" || r.Header.Get("Proxy-Authorization") != "Basic dTpw" || r.Header.Get("X-Fake") != "" {
			t.Error("broker leaked headers or chose wrong target")
		}
		hits.Add(1)
		http.Error(w, "denied", 407)
	}))
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	p := profile(t, Profile{Proxy: upstream.URL, User: "u", Password: "p", Required: true, trust: roots, Hosts: map[string][]string{
		"private.test": {"127.0.0.1"},
		"mixed.test":   {"93.184.216.34", "192.168.1.1"},
		"allowed.test": {"93.184.216.34"},
	}})
	b := broker{p, make(chan struct{}, 1)}
	for _, test := range []struct {
		source, target string
		status         int
	}{
		{"192.0.2.7:1234", "allowed.test:443", 403},
		{"127.0.0.1:1234", "private.test:443", 403},
		{"127.0.0.1:1234", "mixed.test:443", 403},
		{"127.0.0.1:1234", "169.254.169.254:443", 403},
		{"127.0.0.1:1234", "[::1]:443", 403},
		{"127.0.0.1:1234", "allowed.test:8443", 403},
		{"127.0.0.1:1234", "allowed.test:443", 502},
	} {
		r := httptest.NewRequest("CONNECT", test.target, nil)
		r.RemoteAddr = test.source
		r.Header.Set("X-Fake", "bad")
		r.Header.Set("Proxy-Authorization", "Bearer untrusted")
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code != test.status {
			t.Errorf("broker %s: got %d want %d", test.target, w.Code, test.status)
		}
	}
	if hits.Load() != 1 {
		t.Fatal("unexpected upstream requests", hits.Load())
	}
}

func TestResolverFailoverSharesDeadline(t *testing.T) {
	// A silent first resolver is common on networks that block port 53.
	// Leave a share of the request budget for the last configured server.
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	missing := "udp://" + silent.LocalAddr().String()
	fallback := serveDNS(t, profile(t, Profile{DNS: "manual", Resolvers: []string{missing}, Hosts: map[string][]string{"latest.test": {"192.0.2.47"}}}))
	p := profile(t, Profile{DNS: "manual", Resolvers: []string{missing, missing, missing, "tcp://" + fallback}})
	ctx, cancel := context.WithTimeout(t.Context(), 1400*time.Millisecond)
	defer cancel()
	ips, e := p.Lookup(ctx, "ip4", "latest.test")
	if e != nil || len(ips) != 1 || ips[0].String() != "192.0.2.47" {
		t.Fatal("last DNS server was starved", ips, e)
	}
}

// No live DNS query or connection to a distribution server. The proxy
// terminates CONNECT in this test process using a deliberately unrelated
// test certificate. A TCP connection must never count as TLS success.
func TestUpdateProbeSeparatesDNSProxyAndTLS(t *testing.T) {
	badOrigin := httptest.NewTLSServer(http.NotFoundHandler())
	defer badOrigin.Close()
	var contacts atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "93.184.216.34:443" {
			t.Error("unexpected update destination")
			w.WriteHeader(403)
			return
		}
		if contacts.Add(1) == 1 {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		buf.WriteString("HTTP/1.1 200 OK\r\n\r\n")
		buf.Flush()
		if tls.Server(conn, badOrigin.TLS.Clone()).Handshake() == nil {
			t.Error("unexpected TLS trust")
		}
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	check := func(ips ...string) Checks {
		p := profile(t, Profile{Required: true, Proxy: proxy.URL, Hosts: map[string][]string{"deb.debian.org": ips}})
		v := p.ProbeUpdates(ctx)
		if v.Source != "hosts" || !v.Proxy || v.Resolved != len(ips) || v.TLS || v.Failure == "" {
			t.Fatal("unexpected probe result", v)
		}
		return v
	}
	if check("93.184.216.34", "::1").Connected || contacts.Load() != 0 {
		t.Fatal("mixed public/private answers were dialed")
	}
	if check("93.184.216.34").Connected || contacts.Load() != 1 {
		t.Fatal("proxy rejection ignored")
	}
	if !check("93.184.216.34").Connected || contacts.Load() != 2 {
		t.Fatal("TLS rejection was not distinguished from connection failure")
	}
}

func TestPinnedReleaseProxyResolution(t *testing.T) {
	var calls atomic.Int32
	got := make(chan string, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "CONNECT" {
			t.Error(r.Method)
		}
		got <- r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	for _, p := range []Profile{
		{GitHubProxyDNS: true},
		{GitHubProxyDNS: true, Proxy: proxy.URL, DNS: "manual", Resolvers: []string{"192.0.2.1"}},
	} {
		if _, e := p.Normalized(); e == nil {
			t.Fatal("accepted conflicting profile")
		}
	}
	p := profile(t, Profile{Proxy: proxy.URL, Required: true, GitHubProxyDNS: true, Hosts: map[string][]string{
		"github.com": {"93.184.216.34"}, "objects.githubusercontent.com": {"127.0.0.1"},
	}})
	for _, s := range []struct{ endpoint, want string }{
		{"api.github.com:443", "api.github.com:443"},
		{"github.com:443", "93.184.216.34:443"},
		{"release-assets.githubusercontent.com:443", "release-assets.githubusercontent.com:443"},
	} {
		if _, e := p.DialRelease(t.Context(), s.endpoint); e != ErrConnect {
			t.Fatal("proxy failure not propagated", e)
		}
		select {
		case target := <-got:
			if target != s.want {
				t.Error(target)
			}
		case <-time.After(time.Second):
			t.Fatal("no proxy call")
		}
	}
	for _, v := range []string{"api.github.com:8443", "github.com.evil.invalid:443", "objects.githubusercontent.com:443", "127.0.0.1:443"} {
		if _, e := p.DialRelease(t.Context(), v); e != ErrPolicy {
			t.Fatal(v, e)
		}
	}
	if calls.Load() != 3 {
		t.Fatal("unexpected resolution", calls.Load())
	}
}
