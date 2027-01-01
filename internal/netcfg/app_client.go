package netcfg

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
)

// DialApp permits only destinations selected by the policy. A hostname can
// resolve to public unicast addresses only. LAN exceptions are IP literals.
func (n AppNetwork) DialApp(ctx context.Context, base Profile, proto, host string, port int) (net.Conn, error) {
	return n.DialAppPinned(ctx, base, proto, host, port, netip.Addr{})
}

// DialAppPinned additionally requires a selected numeric peer to appear in
// the validated answer set. Proxy bypass matching still uses the original name.
func (n AppNetwork) DialAppPinned(ctx context.Context, base Profile, proto, host string, port int, pin netip.Addr) (net.Conn, error) {
	if !n.Permits(proto, host, port) {
		return nil, ErrPolicy
	}
	p, e := n.Profile(base)
	if e != nil {
		return nil, e
	}
	local, e := net.InterfaceAddrs()
	if e != nil {
		return nil, ErrPolicy
	}
	return p.dialPinned(ctx, net.JoinHostPort(host, strconv.Itoa(port)), func(a netip.Addr) bool {
		for _, x := range local {
			if addr, err := netip.ParsePrefix(x.String()); err == nil && addr.Addr().Unmap() == a.Unmap() {
				return false
			}
		}
		return Public(a) || a.IsPrivate() && a.String() == host
	}, pin)
}
func (n AppNetwork) Exchange(ctx context.Context, profile Profile, m app.Manifest, cmd app.Network) (*app.Result, error) {
	u, e := url.Parse(cmd.URL)
	if e != nil || u.User != nil || u.Opaque != "" || !Host(u.Hostname()) || u.Fragment != "" || strings.ContainsAny(cmd.URL, "\\#\r\n\t ") || !m.Allows(u.Scheme) || len(cmd.Body) > 64<<10 {
		return nil, ErrPolicy
	}
	port := u.Port()
	switch u.Scheme {
	case "https", "http":
		if cmd.Method != "GET" && cmd.Method != "POST" {
			return nil, ErrPolicy
		}
		if port == "" {
			port = "443"
			if u.Scheme == "http" {
				port = "80"
			}
		}
	case "tcp":
		if cmd.Method != "TCP" || u.Path != "" || u.RawQuery != "" || u.ForceQuery {
			return nil, ErrPolicy
		}
	default:
		return nil, ErrPolicy
	}
	num, _ := strconv.Atoi(port)
	if !Port(port) || !n.Permits(u.Scheme, u.Hostname(), num) {
		return nil, ErrPolicy
	}
	ctx, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	read := func(r io.Reader, status int) (*app.Result, error) {
		b, e := io.ReadAll(io.LimitReader(r, app.MaxFile+1))
		if e != nil || len(b) > app.MaxFile {
			return nil, errors.New("应用网络响应超时或过大")
		}
		return &app.Result{Status: status, Content: b}, nil
	}
	if u.Scheme == "tcp" {
		c, e := n.DialApp(ctx, profile, "tcp", u.Hostname(), num)
		if e != nil {
			return nil, e
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		deadline, _ := ctx.Deadline()
		_ = c.SetDeadline(deadline)
		if _, e = c.Write(cmd.Body); e != nil {
			return nil, ErrConnect
		}
		if half, ok := c.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
		return read(c, 200)
	}
	dest := net.JoinHostPort(u.Hostname(), port)
	transport := &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(tx context.Context, network, address string) (net.Conn, error) {
			if !strings.EqualFold(address, dest) {
				return nil, ErrPolicy
			}
			return n.DialApp(tx, profile, u.Scheme, u.Hostname(), num)
		}}
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, cmd.Method, cmd.URL, bytes.NewReader(cmd.Body))
	if e != nil {
		return nil, ErrPolicy
	}
	req.Header.Set("User-Agent", "ZSLM-NAS-App")
	if cmd.Method == "POST" {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	reply, e := client.Do(req)
	if e != nil {
		return nil, ErrConnect
	}
	defer reply.Body.Close()
	return read(reply.Body, reply.StatusCode)
}
