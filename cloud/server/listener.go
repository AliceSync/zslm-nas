package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

// Only inspect a bounded ClientHello with the Go TLS parser. Never send a
// server flight, finish a handshake or touch encrypted HTTP on a NAS route.
type peeker struct {
	net.Conn
	buf bytes.Buffer
}

func (p *peeker) Read(dst []byte) (int, error) {
	left := 65536 - p.buf.Len()
	if left <= 0 {
		return 0, io.ErrShortBuffer
	}
	n, e := p.Conn.Read(dst[:min(left, len(dst))])
	p.buf.Write(dst[:n])
	return n, e
}
func (p *peeker) Write(b []byte) (int, error) { return len(b), nil }

type replay struct {
	net.Conn
	peek *bytes.Reader
}

func (r *replay) Read(b []byte) (int, error) {
	if r.peek.Len() > 0 {
		return r.peek.Read(b)
	}
	return r.Conn.Read(b)
}

type queueListener struct {
	addr    net.Addr
	deliver chan net.Conn
	closed  chan struct{}
	once    sync.Once
}

func incoming(a net.Addr) *queueListener {
	return &queueListener{addr: a, deliver: make(chan net.Conn), closed: make(chan struct{})}
}
func (q *queueListener) Accept() (net.Conn, error) {
	select {
	case <-q.closed:
		return nil, net.ErrClosed
	case c := <-q.deliver:
		return c, nil
	}
}
func (q *queueListener) Close() error   { q.once.Do(func() { close(q.closed) }); return nil }
func (q *queueListener) Addr() net.Addr { return q.addr }

type Config struct {
	// Public and Admin are bound by the caller. Names include the advertised
	// port if different from 443. Zone receives generated per-device hosts.
	Name, AdminName, Zone string
	Site, Panel           tls.Certificate
}
type App struct {
	cfg              Config
	store            *Store
	panel            *panel
	limits           *limiter
	tunnelQ, portalQ *queueListener
}

func New(dir string, c Config) (*App, error) {
	var e error
	if c.Name, e = protocol.Authority(c.Name); e != nil {
		return nil, e
	}
	if c.AdminName, e = protocol.Authority(c.AdminName); e != nil {
		return nil, e
	}
	name, port, _ := net.SplitHostPort(c.Name)
	admin, _, _ := net.SplitHostPort(c.AdminName)
	c.Zone = strings.ToLower(c.Zone)
	if !netcfg.Name(c.Zone) || !strings.Contains(c.Zone, ".") || name == admin || name == c.Zone || admin == c.Zone || strings.HasSuffix(name, "."+c.Zone) || strings.HasSuffix(admin, "."+c.Zone) {
		return nil, errors.New("请隔离公开页、设备域名与管理入口")
	}
	for _, spec := range []struct {
		host string
		pair tls.Certificate
	}{{name, c.Site}, {admin, c.Panel}} {
		if spec.pair.Leaf == nil || protocol.VerifyLeaf(spec.pair.Leaf, spec.host, false) != nil {
			return nil, errors.New("请核对服务端证书名称、用途和有效期")
		}
	}
	store, e := Open(dir, c.Zone, port)
	if e != nil {
		return nil, e
	}
	store.reserved = []string{name, admin}
	for _, device := range store.db.Devices {
		if device.Address != "" && (device.Address == name || device.Address == admin) {
			store.Close()
			return nil, errors.New("设备独立 IP 与服务端地址冲突")
		}
	}
	app := &App{cfg: c, store: store, limits: newLimiter()}
	app.panel = newPanel(store, c)
	return app, nil
}
func (a *App) Close() { a.store.Close() }

func (a *App) route(ctx context.Context, c net.Conn) bool {
	c.SetDeadline(time.Now().Add(9 * time.Second))
	remote, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	if !a.limits.allow(remote, "hello", 180, time.Minute) {
		return false
	}
	p := &peeker{Conn: c}
	var host string
	parsed, tunnel := false, false
	peek := tls.Server(p, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		host = strings.ToLower(info.ServerName)
		tunnel = slices.Contains(info.SupportedProtos, protocol.Marker)
		parsed = true
		return nil, errors.New("routing only")
	}})
	_ = peek.HandshakeContext(ctx)
	if !parsed {
		return false
	}
	wrapped := &replay{c, bytes.NewReader(p.buf.Bytes())}
	public, _, _ := net.SplitHostPort(a.cfg.Name)
	var q *queueListener
	switch {
	case tunnel:
		if host != "" && a.cfg.Site.Leaf.VerifyHostname(host) != nil {
			return false
		}
		if !a.limits.allow(remote, "tunnel", 36, time.Minute) {
			return false
		}
		q = a.tunnelQ
	case host == public:
		q = a.portalQ
	case host == "":
		h, _, _ := net.SplitHostPort(c.LocalAddr().String())
		if ip, e := netip.ParseAddr(h); e == nil {
			h = ip.Unmap().String()
		}
		if h != public && a.store.dispatch(h, visitor{wrapped, remote}) {
			return true
		}
		if _, e := netip.ParseAddr(public); e != nil {
			return false
		}
		q = a.portalQ
	case strings.HasSuffix(host, "."+a.cfg.Zone):
		if !protocol.ValidAccess(strings.TrimSuffix(host, "."+a.cfg.Zone)) {
			return false
		}
		return a.store.dispatch(host, visitor{wrapped, remote})
	default:
		return false
	}
	select {
	case q.deliver <- wrapped:
		return true
	case <-ctx.Done():
		return false
	case <-time.After(2 * time.Second):
		return false
	}
}

func (a *App) servePublic(ctx context.Context, l net.Listener) error {
	pending := make(chan struct{}, 128)
	live := make(chan struct{}, 2048)
	for {
		c, e := l.Accept()
		if e != nil {
			return e
		}
		select {
		case pending <- struct{}{}:
		default:
			c.Close()
			continue
		}
		select {
		case live <- struct{}{}:
		default:
			<-pending
			c.Close()
			continue
		}
		tracked := &counted{Conn: c, release: func() { <-live }}
		go func() {
			defer func() { <-pending }()
			if !a.route(ctx, tracked) {
				tracked.Close()
			}
		}()
	}
}

type counted struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *counted) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }

func webSrv(h http.Handler, pair tls.Certificate) *http.Server {
	return &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}, Handler: h,
		ReadHeaderTimeout: 7 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
}

// Name-less HTTPS can be routed only by the actual destination of an
// accepted TCP connection. Never turn the public portal into a redirect to
// an arbitrary IP supplied by a management request or an imported backup.
func localRoutes(addr net.Addr) map[string]bool {
	out := make(map[string]bool)
	bound, ok := addr.(*net.TCPAddr)
	if !ok {
		return out
	}
	ip := bound.AddrPort().Addr().Unmap()
	if !ip.IsUnspecified() {
		if netcfg.ValidIP(ip) {
			out[ip.String()] = true
		}
		return out
	}
	all, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, r := range all {
		prefix, e := netip.ParsePrefix(r.String())
		if e != nil {
			continue
		}
		a := prefix.Addr().Unmap()
		if netcfg.ValidIP(a) && !a.IsLoopback() && (!ip.Is4() || a.Is4()) {
			out[a.String()] = true
		}
	}
	return out
}
func (a *App) Serve(ctx context.Context, public, admin net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !isLocal(admin.Addr().String()) && !a.panel.initialized() {
		return errors.New("首次设置必须使用回环管理地址")
	}
	routes := localRoutes(public.Addr())
	a.store.mu.Lock()
	a.store.ipRoutes = routes
	a.store.mu.Unlock()
	a.tunnelQ = incoming(public.Addr())
	a.portalQ = incoming(public.Addr())
	control := webSrv(http.HandlerFunc(a.store.tunnel), a.cfg.Site)
	control.ReadTimeout = 0
	control.WriteTimeout = 0
	control.TLSConfig.ClientAuth = tls.RequireAnyClientCert
	control.TLSConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	control.TLSConfig.SessionTicketsDisabled = true
	control.TLSConfig.VerifyConnection = func(s tls.ConnectionState) error {
		if !protocol.Strict(s) || len(s.PeerCertificates) != 1 {
			return errors.New("unsupported link")
		}
		return protocol.VerifyLeaf(s.PeerCertificates[0], "", true)
	}
	control.Protocols = new(http.Protocols)
	control.Protocols.SetHTTP2(true)
	control.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: protocol.TunnelCapacity, WriteByteTimeout: 30 * time.Second}
	control.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if tc, ok := c.(*tls.Conn); ok {
			return context.WithValue(ctx, connKey{}, &transport{raw: tc.NetConn(), until: a.cfg.Site.Leaf.NotAfter.Unix()})
		}
		return ctx
	}
	portal := webSrv(http.HandlerFunc(a.portal), a.cfg.Site)
	management := webSrv(a.panel, a.cfg.Panel)
	errs := make(chan error, 4)
	for _, srv := range []struct {
		h *http.Server
		l net.Listener
	}{{control, a.tunnelQ}, {portal, a.portalQ}, {management, admin}} {
		go func() { errs <- srv.h.ServeTLS(srv.l, "", "") }()
	}
	go func() { errs <- a.servePublic(ctx, public) }()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	cancel()
	public.Close()
	a.store.mu.Lock()
	for _, l := range a.store.online {
		a.store.dropLocked(l)
	}
	a.store.mu.Unlock()
	control.Close()
	portal.Close()
	management.Close()
	return err
}
func isLocal(remote string) bool {
	ip, _, e := net.SplitHostPort(remote)
	a, err := netip.ParseAddr(ip)
	return e == nil && err == nil && a.Unmap().IsLoopback()
}
