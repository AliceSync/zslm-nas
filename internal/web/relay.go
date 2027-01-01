package web

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type switches struct {
	SSH bool `json:"ssh"`
	VNC bool `json:"vnc"`
	DAV bool `json:"dav"`
}
type entrance struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	switches
	Cert []byte `json:"cert"`
	Key  []byte `json:"key"`
}
type gateway struct {
	app      *Server
	commands sync.Mutex
	mu       sync.Mutex
	path     string
	control  link.Socket
	policy   entrance
	invalid  bool
	active   *remote
}
type remote struct {
	link.Welcome
	policy   entrance
	life     net.Conn
	incoming chan net.Conn
	closed   chan struct{}
	once     sync.Once
	server   *http.Server
}
type remoteKey struct{}

func remoteLease(r *http.Request) *remote { v, _ := r.Context().Value(remoteKey{}).(*remote); return v }
func remoteScope(r *http.Request) string {
	if l := remoteLease(r); l != nil {
		return l.Session
	}
	return ""
}
func (l *remote) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.incoming:
		return c, nil
	}
}
func (l *remote) Addr() net.Addr { return l.life.LocalAddr() }
func (l *remote) Close() error   { l.once.Do(func() { close(l.closed); l.life.Close() }); return nil }

type sourced struct {
	net.Conn
	origin net.Addr
}

func (c sourced) RemoteAddr() net.Addr { return c.origin }

func (s *Server) startGateway(ctx context.Context, control link.Socket, ingress string) error {
	if ingress == "" || control.UID < 0 {
		return os.ErrInvalid
	}
	g := &gateway{app: s, path: filepath.Join(s.dir, "remote.json"), control: control}
	if err := secure.LoadBounded(g.path, &g.policy, 1<<20); err != nil && !os.IsNotExist(err) {
		// A corrupt optional relay policy cannot take the local recovery UI
		// offline. Never use even a partially decoded policy.
		g.policy = entrance{}
		g.invalid = true
	}
	_, l, e := local.Listen(ingress, -1, 0666, http.NotFoundHandler())
	if e != nil {
		return e
	}
	s.relay = g
	s.loops.Go(func() {
		stop := context.AfterFunc(ctx, func() { l.Close(); g.disconnect() })
		defer stop()
		slots := make(chan struct{}, 64)
		var group sync.WaitGroup
		defer group.Wait()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			if local.PeerUID(c) != control.UID {
				c.Close()
				continue
			}
			select {
			case slots <- struct{}{}:
				group.Go(func() {
					defer func() { <-slots }()
					if !g.handle(ctx, c) {
						c.Close()
					}
				})
			default:
				c.Close()
			}
		}
	})
	return nil
}
func (g *gateway) disconnect() {
	g.mu.Lock()
	if g.active != nil {
		g.active.Close()
	}
	g.mu.Unlock()
}
func (g *gateway) handle(ctx context.Context, c net.Conn) bool {
	c.SetDeadline(time.Now().Add(6 * time.Second))
	m, e := link.ReadMessage(c)
	if e != nil || len(g.app.store.Snapshot().Users) == 0 || ctx.Err() != nil {
		return false
	}
	if m.Kind == "profile" {
		var p netcfg.Profile
		if g.app.managed {
			query, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			status, e := g.app.osCall(query, "proxy", "system")
			if e != nil {
				return false
			}
			p = status.Settings.NetworkProfile().For(netcfg.Relay)
		}
		link.Reply(c, true, &p)
		return false
	}
	if !secure.Hex(m.Session, 20) || !protocol.ValidID(m.ID) || !protocol.ValidAccess(m.Access) {
		return false
	}
	if m.Kind == "lease" {
		g.lease(ctx, c, m.Welcome)
		return false
	}
	if m.Kind != "stream" {
		return false
	}
	ip, e := netip.ParseAddr(m.Origin)
	if e != nil || ip.Zone() != "" {
		return false
	}
	g.mu.Lock()
	l := g.active
	g.mu.Unlock()
	if l == nil || l.Welcome != m.Welcome || link.Reply(c, true, nil) != nil {
		return false
	}
	c.SetDeadline(time.Time{})
	select {
	case l.incoming <- sourced{c, net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), 0))}:
		return true
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
	case <-l.closed:
	}
	return false
}
func (p entrance) certificate() (tls.Certificate, error) {
	host, _, e := net.SplitHostPort(p.Address)
	cert, load := tls.X509KeyPair(p.Cert, p.Key)
	if load != nil || cert.Leaf == nil || e != nil || protocol.VerifyLeaf(cert.Leaf, host, false) != nil {
		return tls.Certificate{}, errors.New("请核对入口证书、外部域名、私钥与有效期")
	}
	// Never share a wildcard private key between different NAS devices.
	for _, n := range cert.Leaf.DNSNames {
		if strings.Contains(n, "*") {
			return tls.Certificate{}, errors.New("请使用本机专属证书")
		}
	}
	return cert, nil
}

func (g *gateway) lease(ctx context.Context, c net.Conn, w link.Welcome) {
	g.mu.Lock()
	policy := g.policy
	if ctx.Err() != nil || policy.ID != w.ID || policy.Address != w.Address || g.active != nil {
		g.mu.Unlock()
		link.Reply(c, false, nil)
		return
	}
	cert, e := policy.certificate()
	if e != nil {
		g.mu.Unlock()
		link.Reply(c, false, nil)
		return
	}
	host, _, _ := net.SplitHostPort(w.Address)
	l := &remote{Welcome: w, policy: policy, life: c, incoming: make(chan net.Conn), closed: make(chan struct{})}
	l.server = &http.Server{Handler: g.app, ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 75 * time.Second, MaxHeaderBytes: 32 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, remoteKey{}, l) },
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
			Certificates: []tls.Certificate{cert}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if time.Now().After(cert.Leaf.NotAfter) {
					return nil, os.ErrPermission
				}
				if _, e := netip.ParseAddr(host); e == nil && hello.ServerName == "" || strings.EqualFold(host, hello.ServerName) {
					return nil, nil
				}
				return nil, os.ErrPermission
			}}}
	g.active = l
	g.mu.Unlock()
	defer func() {
		l.Close()
		l.server.Close()
		g.mu.Lock()
		if g.active == l {
			g.active = nil
		}
		g.mu.Unlock()
		g.app.auth.mu.Lock()
		for k, a := range g.app.auth.active {
			if a.Scope == w.Session {
				delete(g.app.auth.active, k)
			}
		}
		g.app.auth.mu.Unlock()
		g.app.sweep()
	}()
	if link.Reply(c, true, nil) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	expiry := time.AfterFunc(time.Until(cert.Leaf.NotAfter), func() { l.Close() })
	defer expiry.Stop()
	go func() { defer l.Close(); var b [1]byte; c.Read(b[:]) }()
	_ = l.server.ServeTLS(l, "", "")
}

func (s *Server) checkRemote(w http.ResponseWriter, r *http.Request, l *remote) bool {
	select {
	case <-l.closed:
		http.Error(w, "disconnected", 403)
		return false
	default:
	}
	if r.TLS == nil || !protocol.Matches(r.Host, l.Address) {
		http.Error(w, "misdirected", 421)
		return false
	}
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "X-Remote-User"} {
		r.Header.Del(name)
	}
	path := r.URL.Path
	if len(s.store.Snapshot().Users) == 0 || path == "/api/setup" || path == "/api/remote" ||
		!l.policy.DAV && (path == "/dav" || strings.HasPrefix(path, "/dav/")) {
		http.Error(w, "forbidden", 403)
		return false
	}
	if path == "/_relay/enter" {
		if r.Method != "GET" || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.Header.Get("Sec-Fetch-Dest") != "" && r.Header.Get("Sec-Fetch-Dest") != "document" || r.Header.Get("Sec-Fetch-Mode") != "" && r.Header.Get("Sec-Fetch-Mode") != "navigate" {
			http.Error(w, "forbidden", 403)
			return false
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		io.WriteString(w, strings.ReplaceAll(landing, "作死Nas", html.EscapeString(s.store.Snapshot().DeviceName())))
		return false
	}
	return true
}

const landing = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>作死Nas · 远程访问</title><link rel="icon" href="/logo.svg" type="image/svg+xml"><style>body{font:16px system-ui;background:#eaf6ff url(/coast.png) center/cover;display:grid;place-items:center;min-height:100dvh;margin:0;color:#123653}main{padding:36px;border-radius:26px;background:#fffffff2;box-shadow:0 20px 60px #16456325}a{display:block;background:#176bdf;color:white;padding:12px;text-align:center;border-radius:13px;text-decoration:none}img{width:55px}</style><main><img src="/logo.svg" alt=""><h2>已到达你的 NAS</h2><p>请核对浏览器中的设备地址与证书。</p><a href="/">继续访问 作死Nas</a></main></html>`

func (g *gateway) update(v entrance) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := secure.Save(g.path, v); err != nil {
		return err
	}
	if g.active != nil {
		g.active.Close()
	}
	g.policy = v
	g.invalid = false
	return nil
}
func (g *gateway) command(ctx context.Context, c link.Command) (link.Status, error) {
	st, err := g.control.Command(ctx, c)
	if err != nil {
		return st, errors.New("连接进程未响应，请检查 zslm-nas-link 服务")
	}
	if st.Error != "" {
		return st, errors.New(st.Error)
	}
	return st, nil
}
func (g *gateway) summary(st link.Status) any {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.policy
	out := map[string]any{"link": st, "features": p.switches, "authorized": p.ID != "" && p.ID == st.ID && p.Address == st.Address, "active": g.active != nil}
	if g.invalid {
		out["warning"] = "入口策略文件损坏，已关闭远程访问。请在本机检查状态文件，重新核对并授权。"
	}
	if st.Address != "" {
		out["url"] = protocol.URL(st.Address)
	}
	if p.ID != "" {
		out["approved"] = p.Address
		if cert, e := p.certificate(); e == nil {
			out["fingerprint"] = protocol.Fingerprint(cert.Leaf.Raw)
			out["expires"] = cert.Leaf.NotAfter.Unix()
		}
	}
	return out
}
func (s *Server) remoteAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin || a.Scope != "" || s.demo || s.relay == nil {
		return nil, os.ErrPermission
	}
	g := s.relay
	if r.Method == "GET" {
		if r.URL.Query().Get("view") == "certificate" {
			g.mu.Lock()
			p := g.policy
			g.mu.Unlock()
			pair, err := p.certificate()
			if err != nil {
				return nil, err
			}
			// Re-encode the parsed leaf only. A PEM input can contain other
			// blocks (including a private key) and must never be returned.
			w.Header().Set("Content-Disposition", `attachment; filename="zslm-nas-remote.crt"`)
			w.Header().Set("Content-Type", "application/x-pem-file")
			return nil, pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: pair.Leaf.Raw})
		}
		state, err := g.command(r.Context(), link.Command{Action: "status"})
		if err != nil {
			return nil, err
		}
		return g.summary(state), nil
	}
	var in struct {
		Command   link.Command `json:"command"`
		Challenge string       `json:"challenge"`
		OTP       string       `json:"otp"`
		Address   string       `json:"address"`
		Features  switches     `json:"features"`
		Cert      string       `json:"cert"`
		Key       string       `json:"key"`
		Generate  bool         `json:"generate"`
	}
	if e := secure.Decode(http.MaxBytesReader(w, r.Body, 96<<10), &in); e != nil {
		return nil, errors.New("连接设置无效")
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	if s.store.Snapshot().Users[a.User].EmailOTP {
		if !s.checkMail(a, "relay", in.Challenge, in.OTP) {
			return nil, errAuth
		}
	} else if s.store.Snapshot().Users[a.User].MFA != "" {
		if !s.auth.allow("remote-mfa:"+a.User, 8) || s.verifyOTP(a.User, in.OTP, a.Revision) != nil {
			return nil, errAuth
		}
		s.auth.reset("remote-mfa:" + a.User)
	}
	g.commands.Lock()
	defer g.commands.Unlock()
	if _, ok := s.valid(a.ID, false); !ok {
		return nil, errExpired
	}
	op := in.Command.Action
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	switch op {
	case "authorize":
		current, e := g.command(ctx, link.Command{Action: "status"})
		if e != nil {
			return nil, e
		}
		if !current.Enabled || current.Address == "" || in.Address != current.Address || !protocol.ValidID(current.ID) {
			return nil, errors.New("访问地址已变更，请重新核对")
		}
		g.mu.Lock()
		p := g.policy
		g.mu.Unlock()
		if p.Address != in.Address || p.ID != current.ID {
			p = entrance{ID: current.ID, Address: in.Address}
		}
		p.switches = in.Features
		switch {
		case in.Cert != "" || in.Key != "":
			p.Cert, p.Key = []byte(in.Cert), []byte(in.Key)
		case len(p.Cert) == 0 || in.Generate:
			h, _, _ := net.SplitHostPort(p.Address)
			if p.Cert, p.Key, e = protocol.SelfSigned(false, h); e != nil {
				return nil, e
			}
		}
		if _, e = p.certificate(); e != nil {
			return nil, e
		}
		if e = g.update(p); e != nil {
			return nil, e
		}
		in.Command = link.Command{Action: "start"}
	case "forget":
		if e := g.update(entrance{}); e != nil {
			return nil, e
		}
	case "stop":
		g.disconnect()
	case "bind", "stage", "switch", "start":
	default:
		return nil, os.ErrPermission
	}
	st, e := g.command(ctx, in.Command)
	s.audit.record(a.User, ip(r), "远程访问 · "+op, "", e == nil)
	if e != nil {
		return nil, e
	}
	return g.summary(st), nil
}
