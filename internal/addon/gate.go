package addon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

// The only outward-facing socket visible inside the signed AutoTask service.
// There is no generic dial method. IP-only CONNECT is checked against the
// HTTP authority or TLS server name and a fresh, public DNS answer.
const GateName = "out.sock"
const isolatedGate = "/broker/" + GateName
const proxyAddress = "127.0.0.1:10791"

type Policy struct {
	Network netcfg.AppNetwork
	Base    netcfg.Profile
	Changed <-chan struct{}
	Routes  <-chan struct{}
}
type Authorize func(context.Context, string) (Policy, error)

func (p Policy) lookup(ctx context.Context, name string) ([]string, error) {
	if !netcfg.Name(name) || !strings.Contains(name, ".") || strings.HasSuffix(name, ".localhost") {
		return nil, netcfg.ErrPolicy
	}
	permitted := p.Network.Mode == "public"
	for _, rule := range p.Network.Rules {
		if rule.Target == name && (rule.Protocol == "https" || rule.Protocol == "http") {
			permitted = true
		}
	}
	if !permitted {
		return nil, netcfg.ErrPolicy
	}
	profile, err := p.Network.Profile(p.Base)
	if err != nil {
		return nil, err
	}
	ips, err := profile.Lookup(ctx, "ip", name)
	if err != nil || len(ips) == 0 {
		return nil, netcfg.ErrDNS
	}
	var answers []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if !netcfg.Public(ip) {
			return nil, netcfg.ErrPolicy
		}
		answers = append(answers, ip.String())
	}
	return answers, nil
}

// Gate accepts one request per authenticated Unix connection. Changes to
// the active policy close in-flight exchanges, including long downloads.
func Gate(parent context.Context, uid int, authorize Authorize, report func(string, error)) http.Handler {
	slots := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refuse := func() { w.WriteHeader(http.StatusForbidden) }
		if uid <= 0 || local.UID(r) != uid || r.Method != "POST" || r.Host != "local" || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.Path != "/lookup" && r.URL.Path != "/connect" {
			refuse()
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(parent, time.Hour)
		defer cancel()
		stop := context.AfterFunc(r.Context(), cancel)
		defer stop()
		preflight, done := context.WithTimeout(ctx, 8*time.Second)
		defer done()
		p, e := authorize(preflight, r.Header.Get("X-App-Build"))
		if e != nil || p.Network.Mode == "off" || p.Network.Check() != nil {
			refuse()
			return
		}
		go func() {
			select {
			case <-p.Changed:
				cancel()
			case <-p.Routes:
				cancel()
			case <-ctx.Done():
			}
		}()
		target := r.Header.Get("X-Target")
		if r.URL.Path == "/lookup" {
			answers, err := p.lookup(preflight, target)
			if err != nil || ctx.Err() != nil {
				refuse()
				return
			}
			_ = json.NewEncoder(w).Encode(answers)
			return
		}
		addr, e := netip.ParseAddrPort(target)
		if e != nil || !netcfg.Public(addr.Addr()) || addr.Addr().Is4In6() || addr.Port() == 0 {
			refuse()
			return
		}
		hijack, ok := w.(http.Hijacker)
		if !ok {
			refuse()
			return
		}
		client, rw, e := hijack.Hijack()
		if e != nil {
			return
		}
		defer client.Close()
		closeOnStop := context.AfterFunc(ctx, func() { client.Close() })
		defer closeOnStop()
		_ = client.SetDeadline(time.Now().Add(18 * time.Second))
		if _, e = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
			return
		}
		// The component sees only this CONNECT response. Parse and authorize
		// the inner protocol before making any connection to the named peer.
		head, e := rw.Reader.Peek(1)
		if e != nil {
			return
		}
		if head[0] == 22 {
			e = p.forwardTLS(ctx, client, rw.Reader, addr)
		} else {
			e = p.forwardHTTP(ctx, client, rw.Reader, addr)
		}
		if e != nil && report != nil && ctx.Err() == nil {
			report("AutoTask", e)
		}
	})
}

type inspectHello struct {
	net.Conn
	r io.Reader
}

func (c inspectHello) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c inspectHello) Write([]byte) (int, error)  { return 0, netcfg.ErrPolicy }

// Parse ClientHello with the standard library. Never terminate, decrypt,
// forge a response, or forward a client certificate to any other endpoint.
func hello(ctx context.Context, c net.Conn, r io.Reader) (string, []byte, error) {
	var prefix bytes.Buffer
	tapped := inspectHello{c, io.TeeReader(io.LimitReader(r, 128<<10), &prefix)}
	var name string
	seen := false
	probe := tls.Server(tapped, &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name = strings.ToLower(h.ServerName)
		seen = true
		return nil, netcfg.ErrPolicy
	}})
	_ = probe.HandshakeContext(ctx)
	if !seen || name != "" && !netcfg.Name(name) {
		return "", nil, netcfg.ErrPolicy
	}
	return name, prefix.Bytes(), nil
}
func (p Policy) dial(ctx context.Context, proto, host string, addr netip.AddrPort) (net.Conn, error) {
	if host == "" {
		host = addr.Addr().String()
	}
	prefix, stop := context.WithTimeout(ctx, 16*time.Second)
	defer stop()
	return p.Network.DialAppPinned(prefix, p.Base, proto, host, int(addr.Port()), addr.Addr())
}
func (p Policy) forwardTLS(ctx context.Context, c net.Conn, r *bufio.Reader, addr netip.AddrPort) error {
	name, data, e := hello(ctx, c, r)
	if e != nil {
		return e
	}
	peer, e := p.dial(ctx, "https", name, addr)
	if e != nil {
		return e
	}
	defer peer.Close()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	_ = peer.SetDeadline(deadline)
	if _, e = peer.Write(data); e != nil {
		return e
	}
	pipe(ctx, c, r, peer)
	return nil
}
func pipe(ctx context.Context, client net.Conn, src io.Reader, peer net.Conn) {
	defer peer.Close()
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); peer.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(peer, src)
		if w, ok := peer.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		} else {
			peer.Close()
		}
	}()
	_, _ = io.Copy(client, peer)
	client.Close()
	peer.Close()
	<-done
}

// Plain HTTP gets one parsed request, with no pipelining, proxy headers,
// connection upgrades, or unvalidated redirects.
func (p Policy) forwardHTTP(ctx context.Context, c net.Conn, r *bufio.Reader, addr netip.AddrPort) error {
	limited := io.LimitedReader{R: r, N: 64 << 10}
	req, e := http.ReadRequest(bufio.NewReader(&limited))
	if e != nil || limited.N <= 0 || req.Method == "CONNECT" || req.Host == "" || req.URL.IsAbs() || req.URL.Opaque != "" || req.URL.User != nil || req.Header.Get("Upgrade") != "" || req.ProtoMajor != 1 || req.ContentLength > 1<<30 {
		return netcfg.ErrPolicy
	}
	limited.N = 1 << 30
	port := strconv.Itoa(int(addr.Port()))
	host, number, err := net.SplitHostPort(req.Host)
	if err != nil {
		if port != "80" || strings.ContainsAny(req.Host, "[]:@/") {
			return netcfg.ErrPolicy
		}
		host = req.Host
	} else if number != port {
		return netcfg.ErrPolicy
	}
	host = strings.ToLower(host)
	if !netcfg.Host(host) {
		return netcfg.ErrPolicy
	}
	req = req.WithContext(ctx)
	req.Close = true
	req.RequestURI = ""
	req.URL.Scheme = "http"
	req.URL.Host = req.Host
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authenticate")
	tr := http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, ResponseHeaderTimeout: 2 * time.Minute,
		DialContext: func(_ context.Context, _, target string) (net.Conn, error) {
			if !strings.EqualFold(target, net.JoinHostPort(host, port)) {
				return nil, netcfg.ErrPolicy
			}
			return p.dial(ctx, "http", host, addr)
		}}
	defer tr.CloseIdleConnections()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusSwitchingProtocols {
		return errors.New("组件不支持协议升级")
	}
	res.Close = true
	return res.Write(c)
}
