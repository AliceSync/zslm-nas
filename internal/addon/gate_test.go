package addon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

func TestComponentGateChecksPeerProtocolDNSAndWithdrawal(t *testing.T) {
	t.Run("permissions", func(t *testing.T) { exerciseGate(t, false) })
	t.Run("network", func(t *testing.T) { exerciseGate(t, true) })
}
func exerciseGate(t *testing.T, changeRoute bool) {
	if os.Getuid() == 0 {
		t.Skip("requires an unprivileged Unix peer")
	}
	const domain = "tasks.example.org"
	const ip = "93.184.216.34"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	revoked := make(chan struct{})
	testTLS := httptest.NewTLSServer(http.NotFoundHandler())
	defer testTLS.Close()
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || !slices.Contains([]string{ip + ":443", ip + ":80"}, r.Host) {
			t.Error("unexpected destination")
			w.WriteHeader(403)
			return
		}
		calls.Add(1)
		c, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(6 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		if strings.HasSuffix(r.Host, ":443") {
			stream := tls.Server(c, testTLS.TLS.Clone())
			if err := stream.HandshakeContext(ctx); err != nil {
				return
			}
			if stream.ConnectionState().ServerName != domain {
				t.Error("wrong TLS route")
			}
			io.WriteString(stream, "ready")
			io.Copy(io.Discard, stream)
			return
		}
		query, e := http.ReadRequest(bufio.NewReader(c))
		if e != nil || query.Host != domain || query.Header.Get("Proxy-Authorization") != "" || query.URL.Path != "/news" {
			t.Error("unexpected HTTP authority or proxy credentials")
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}))
	defer upstream.Close()
	p := Policy{Base: netcfg.Profile{Hosts: map[string][]string{domain: {ip}, "mixed.example.org": {ip, "10.0.0.2"}}},
		Network: netcfg.AppNetwork{Mode: "list", Route: netcfg.Route{Mode: "custom", Proxy: upstream.URL},
			Rules: []netcfg.Destination{{Target: domain, Protocol: "https", Port: 443}, {Target: domain, Protocol: "http", Port: 80}, {Target: "mixed.example.org", Protocol: "https", Port: 443}}},
		Changed: revoked}
	if changeRoute {
		p.Routes, p.Changed = p.Changed, nil
	}
	gate := Gate(ctx, os.Getuid(), func(_ context.Context, v string) (Policy, error) {
		if v != "verified" {
			return Policy{}, os.ErrPermission
		}
		return p, nil
	}, nil)
	dir, err := os.MkdirTemp("/tmp", "gate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "g")
	srv, l, e := local.Listen(path, -1, 0600, gate)
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()
	go srv.Serve(l)
	a := connector{os.Getuid(), "verified", path}
	if found, e := a.lookup(ctx, domain); e != nil || !slices.Equal(found, []string{ip}) {
		t.Fatal(found, e)
	}
	for _, wrong := range []string{"other.example.org", "mixed.example.org", "localhost"} {
		if _, e = a.lookup(ctx, wrong); e == nil {
			t.Fatal("invalid lookup", wrong)
		}
	}
	for _, wrong := range []connector{{os.Getuid(), "wrong", path}, {os.Getuid() + 1, "verified", path}} {
		if _, e = wrong.lookup(ctx, domain); e == nil {
			t.Fatal("untrusted peer")
		}
	}
	proxy := httptest.NewServer(a.proxy(ctx))
	defer proxy.Close()
	connect := func(dst string) net.Conn {
		t.Helper()
		// Match the fixture's HTTP budget while keeping the shared test
		// deadline and the separate stream revocation check unchanged.
		dial := net.Dialer{Timeout: 4 * time.Second}
		c, err := dial.DialContext(ctx, "tcp", proxy.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		t.Cleanup(func() { c.Close() })
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dst, dst)
		res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
		if err != nil || res.StatusCode != 200 {
			t.Fatal("connect", dst, err)
		}
		return c
	}
	for _, bad := range []string{"another.example.org", "tasks.example.org:443", "10.0.0.5"} {
		c := connect(ip + ":80")
		fmt.Fprintf(c, "GET /news HTTP/1.1\r\nHost: %s\r\n\r\n", bad)
		var b [1]byte
		if n, e := c.Read(b[:]); n != 0 || e == nil {
			t.Fatal("bad HTTP authority accepted")
		}
		c.Close()
	}
	c := connect(ip + ":80")
	fmt.Fprintf(c, "GET /news HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: test-only\r\n\r\n", domain)
	resp, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || string(body) != "ok" {
		t.Fatal("HTTP proxy", e)
	}
	startTLS := func(addr, host string) *tls.Conn {
		return tls.Client(connect(addr), &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12,
			InsecureSkipVerify: true, // pin only this in-memory fixture's certificate
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, testTLS.Certificate().Raw) {
					return os.ErrPermission
				}
				return nil
			}})
	}
	for _, pair := range [][2]string{{ip + ":443", "other.example.org"}, {ip + ":443", ""}, {ip + ":80", domain}, {"1.1.1.1:443", domain}} {
		conn := startTLS(pair[0], pair[1])
		if conn.HandshakeContext(ctx) == nil {
			t.Fatal("wrong SNI, port or pin accepted")
		}
		conn.Close()
	}
	stream := startTLS(ip+":443", domain)
	if e := stream.HandshakeContext(ctx); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 5)
	if _, e = io.ReadFull(stream, buf); e != nil || string(buf) != "ready" || calls.Load() != 2 {
		t.Fatal(e, calls.Load())
	}
	close(revoked)
	stream.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := stream.Read(buf); e == nil || os.IsTimeout(e) {
		t.Fatal("revoked tunnel still open", e)
	}
}
