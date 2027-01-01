package netcfg

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const BrokerAddress = StubIP + ":871"
const BrokerURL = "http://" + BrokerAddress

func (p Profile) Broker() bool {
	return p.Proxy != "" && (p.User != "" || p.DNS != "" || len(p.Hosts) > 0 || strings.HasPrefix(p.Proxy, "socks5://") || p.Required)
}
func (p Profile) EnvironmentProxy() string {
	if p.Broker() {
		return BrokerURL
	}
	return p.Proxy
}
func (p Profile) Active() bool { return p.Broker() || p.DNS != "" || p.APTBroker() }

type broker struct {
	profile Profile
	slots   chan struct{}
}

func (b broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, e := netip.ParseAddrPort(r.RemoteAddr)
	h, port, err := net.SplitHostPort(r.Host)
	if e != nil || !peer.Addr().IsLoopback() || err != nil || r.Method != "CONNECT" || port != "443" || !Host(h) || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "forbidden", 403)
		return
	}
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		http.Error(w, "busy", 503)
		return
	}
	ctx, done := context.WithTimeout(r.Context(), 20*time.Second)
	defer done()
	ips, e := b.profile.Lookup(ctx, "ip", h)
	if e != nil || len(ips) == 0 {
		http.Error(w, "dns", 502)
		return
	}
	local, e := net.InterfaceAddrs()
	if e != nil {
		http.Error(w, "blocked", 403)
		return
	}
	for _, a := range ips {
		if !Public(a) {
			http.Error(w, "blocked", 403)
			return
		}
		for _, addr := range local {
			if n, e := netip.ParsePrefix(addr.String()); e == nil && n.Addr().Unmap() == a.Unmap() {
				http.Error(w, "blocked", 403)
				return
			}
		}
	}
	// This loopback-only adapter is limited to public HTTPS. It never forwards
	// caller-supplied headers or chooses an alternate upstream on failure.
	upstreamProxy := b.profile.Proxy
	if b.profile.bypass(h) && !b.profile.Required {
		upstreamProxy = ""
	}
	var upstream net.Conn
	for _, ip := range ips {
		upstream, e = b.profile.DialVerified(ctx, net.JoinHostPort(ip.Unmap().String(), "443"), upstreamProxy)
		if e == nil {
			break
		}
	}
	if e != nil || upstream == nil {
		http.Error(w, "proxy", 502)
		return
	}
	defer upstream.Close()
	downstream, buf, e := http.NewResponseController(w).Hijack()
	if e != nil {
		return
	}
	defer downstream.Close()
	deadline := time.Now().Add(4 * time.Hour)
	upstream.SetDeadline(deadline)
	downstream.SetDeadline(deadline)
	if _, e = io.WriteString(downstream, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		io.Copy(upstream, buf.Reader)
		upstream.Close()
	}()
	io.Copy(downstream, upstream)
	downstream.Close()
	<-exited
}

func notifyReady() error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return nil
	}
	c, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if e != nil {
		return e
	}
	defer c.Close()
	_, e = c.Write([]byte("READY=1"))
	return e
}

// ServeLocal is run as zslm-nas-net with only CAP_NET_BIND_SERVICE. The
// profile is a systemd credential, never a command-line parameter.
func ServeLocal(parent context.Context) error {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" || os.Geteuid() == 0 {
		return os.ErrPermission
	}
	var p Profile
	if e := secure.Load(filepath.Join(dir, "network.json"), &p); e != nil {
		return errors.New("无法读取本机网络配置")
	}
	p, e := p.Normalized()
	if e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	results := make(chan error, 3)
	if p.DNS != "" {
		stub, e := NewStub(p)
		if e != nil {
			return e
		}
		udp, e := net.ListenPacket("udp4", StubAddress)
		if e != nil {
			return e
		}
		defer udp.Close()
		tcp, e := net.Listen("tcp4", StubAddress)
		if e != nil {
			return e
		}
		defer tcp.Close()
		go func() { results <- stub.Serve(ctx, udp, tcp) }()
	}
	if p.Broker() {
		l, e := net.Listen("tcp4", BrokerAddress)
		if e != nil {
			return e
		}
		defer l.Close()
		s := &http.Server{Handler: broker{p, make(chan struct{}, 32)}, MaxHeaderBytes: 16384, ReadHeaderTimeout: 6 * time.Second, IdleTimeout: 10 * time.Second}
		defer s.Close()
		go func() { results <- s.Serve(l) }()
	}
	if p.APTBroker() {
		l, err := net.Listen("tcp4", APTAddress)
		if err != nil {
			return err
		}
		defer l.Close()
		service := broker{p.For(APT), make(chan struct{}, 16)}
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "deb.debian.org:443" && r.Host != "security.debian.org:443" {
				http.Error(w, "forbidden", 403)
				return
			}
			service.ServeHTTP(w, r)
		})
		server := &http.Server{Handler: handler, MaxHeaderBytes: 16384, ReadHeaderTimeout: 6 * time.Second, IdleTimeout: 10 * time.Second}
		defer server.Close()
		go func() { results <- server.Serve(l) }()
	}
	if err := notifyReady(); err != nil {
		return err
	}
	if !p.Active() {
		return nil
	}
	select {
	case <-ctx.Done():
		return nil
	case e := <-results:
		return e
	}
}

type Checks struct {
	Source    string `json:"source"`
	Resolved  int    `json:"resolved"`
	Proxy     bool   `json:"proxy"`
	Connected bool   `json:"connected"`
	TLS       bool   `json:"tls"`
	Failure   string `json:"failure,omitempty"`
}

// ProbeUpdates makes a TLS handshake only, never an HTTP request or APT
// transaction. The target is fixed to a managed Debian source.
func (p Profile) ProbeUpdates(ctx context.Context) Checks {
	const host = "deb.debian.org"
	custom := p.APTBroker()
	p = p.For(APT)
	status := Checks{Source: p.DNS, Proxy: p.Proxy != "" && !p.bypass(host)}
	if status.Source == "" {
		status.Source = "system"
	}
	if len(p.Hosts[host]) > 0 {
		status.Source = "hosts"
	}
	ips, e := p.Lookup(ctx, "ip", host)
	if e != nil || len(ips) == 0 {
		status.Failure = ErrDNS.Error()
		return status
	}
	status.Resolved = len(ips)
	var c net.Conn
	for _, a := range ips {
		if !Public(a) {
			status.Failure = "更新域名指向非公网地址"
			return status
		}
	}
	for _, a := range ips {
		target := net.JoinHostPort(a.Unmap().String(), "443")
		if status.Proxy {
			if custom || p.Broker() {
				c, e = p.DialVerified(ctx, target, p.Proxy)
			} else {
				c, e = p.connect(ctx, "deb.debian.org:443")
			}
		} else {
			c, e = dialer.DialContext(ctx, "tcp", target)
		}
		if e == nil {
			break
		}
	}
	if e != nil {
		status.Failure = "目标或代理连接失败"
		return status
	}
	defer c.Close()
	status.Connected = true
	session := tls.Client(c, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if session.HandshakeContext(ctx) != nil {
		status.Failure = "证书校验失败，请核对时间及可信根证书"
		return status
	}
	status.TLS = true
	return status
}

func (p Profile) ValidateLocal() error {
	if p.Proxy == "" {
		return nil
	}
	u, e := url.Parse(p.Proxy)
	if e != nil || u.Host == BrokerAddress || u.Host == APTAddress || u.Hostname() == "localhost" && (u.Port() == "871" || u.Port() == "872") {
		return errors.New("系统代理不能指向本机转接端口")
	}
	for _, v := range p.Hosts[strings.ToLower(u.Hostname())] {
		if v == StubIP && (u.Port() == "871" || u.Port() == "872") {
			return errors.New("代理映射不能指向本机转接端口")
		}
	}
	return nil
}
