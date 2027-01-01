package addon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

// A signed component runs with only loopback in PrivateNetwork. The two
// loopback listeners understand only DNS A/AAAA and numeric HTTP CONNECT.
type connector struct {
	uid     int
	version string
	socket  string
}

func (a connector) dial(ctx context.Context) (net.Conn, error) {
	c, e := local.Dial(ctx, a.socket)
	if e != nil {
		return nil, ErrUnavailable
	}
	if a.uid <= 0 || local.PeerUID(c) != a.uid {
		c.Close()
		return nil, ErrUnavailable
	}
	return c, nil
}
func (a connector) lookup(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	tr := http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 4096, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) { return a.dial(ctx) }}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://local/lookup", nil)
	req.Header.Set("X-App-Build", a.version)
	req.Header.Set("X-Target", name)
	resp, e := tr.RoundTrip(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	var result []string
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result) != nil || len(result) == 0 || len(result) > 128 {
		return nil, netcfg.ErrDNS
	}
	for _, s := range result {
		ip, err := netip.ParseAddr(s)
		if err != nil || !netcfg.Public(ip) {
			return nil, netcfg.ErrPolicy
		}
	}
	return result, nil
}
func (a connector) proxy(ctx context.Context) http.Handler {
	slots := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, e := netip.ParseAddrPort(r.Host)
		if e != nil || !netcfg.Public(target.Addr()) || target.Port() == 0 || r.Method != "CONNECT" || r.RequestURI != r.Host || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Proxy-Authorization") != "" {
			w.WriteHeader(403)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(429)
			return
		}
		peer, e := a.dial(r.Context())
		if e != nil {
			w.WriteHeader(503)
			return
		}
		defer peer.Close()
		hijack, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(503)
			return
		}
		c, b, err := hijack.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Hour))
		_ = peer.SetDeadline(time.Now().Add(time.Hour))
		if _, err = fmt.Fprintf(peer, "POST /connect HTTP/1.1\r\nHost: local\r\nX-App-Build: %s\r\nX-Target: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", a.version, target); err != nil {
			return
		}
		pipe(ctx, c, b.Reader, peer)
	})
}
func (a connector) serveDNS(ctx context.Context, l *net.UDPConn) error {
	slots := make(chan struct{}, 12)
	for {
		buf := make([]byte, 4097)
		count, from, e := l.ReadFromUDPAddrPort(buf)
		if e != nil {
			return e
		}
		if count > 4096 || !from.Addr().IsLoopback() {
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			continue
		}
		go func() {
			defer func() { <-slots }()
			answer := netcfg.LocalAnswer(buf[:count], func(name string) ([]string, error) { return a.lookup(ctx, name) })
			if len(answer) > 0 {
				_, _ = l.WriteToUDPAddrPort(answer, from)
			}
		}()
	}
}
func privateNetwork() bool {
	b, e := os.ReadFile("/proc/self/net/dev")
	if e != nil {
		return false
	}
	lo := false
	for _, line := range strings.Split(string(b), "\n") {
		if n, _, ok := strings.Cut(line, ":"); ok {
			if strings.TrimSpace(n) != "lo" {
				return false
			}
			lo = true
		}
	}
	conf, e := os.ReadFile("/etc/resolv.conf")
	return e == nil && lo && strings.TrimSpace(string(conf)) == "nameserver 127.0.0.1"
}
func (a connector) listen(parent context.Context, stop context.CancelFunc) (func(), error) {
	if !privateNetwork() {
		return nil, os.ErrPermission
	}
	udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	if e != nil {
		return nil, e
	}
	listen, e := net.Listen("tcp4", proxyAddress)
	if e != nil {
		udp.Close()
		return nil, e
	}
	server := &http.Server{Handler: a.proxy(parent), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 4096, IdleTimeout: 15 * time.Second}
	go func() {
		if e := a.serveDNS(parent, udp); e != nil {
			stop()
		}
	}()
	go func() {
		if e := server.Serve(listen); e != nil {
			stop()
		}
	}()
	return func() { server.Close(); listen.Close(); udp.Close() }, nil
}

// Only the DNS listener needs a privileged port. The forked executable
// must not inherit the supervisor's ambient capability.
func startChild(cmd *exec.Cmd) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const prCapAmbient, prCapAmbientClearAll = 47, 4
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	return cmd.Start()
}

type route struct {
	Proxy struct {
		Mode string `json:"mode"`
		URL  string `json:"url"`
	} `json:"proxy"`
	DNS struct {
		Mode string `json:"mode"`
	} `json:"dns"`
}

func defaultRoute() route {
	var v route
	v.Proxy.Mode = "custom"
	v.Proxy.URL = "http://" + proxyAddress
	v.DNS.Mode = "system"
	return v
}
func managedSettings(src []byte) ([]byte, error) {
	var v map[string]json.RawMessage
	if json.Unmarshal(src, &v) != nil || v == nil {
		return nil, ErrRequest
	}
	// Do not leave any case variants for a case-insensitive Go decoder.
	for k := range v {
		if strings.EqualFold(k, "network") {
			delete(v, k)
		}
	}
	v["network"], _ = json.Marshal(defaultRoute())
	return json.Marshal(v)
}
func (p *provider) ensureRoute(ctx context.Context, body []byte) error {
	var state struct{ Settings json.RawMessage }
	if json.Unmarshal(body, &state) != nil {
		return ErrUnavailable
	}
	fixed, e := managedSettings(state.Settings)
	if e != nil {
		return e
	}
	var current struct{ Network json.RawMessage }
	if json.Unmarshal(state.Settings, &current) != nil {
		return ErrRequest
	}
	desired, _ := json.Marshal(defaultRoute())
	if bytes.Equal(current.Network, desired) {
		return nil
	}
	res, e := p.call(ctx, Request{Method: "PUT", Path: "/api/settings", Body: string(fixed)})
	if e != nil || res.Status != 200 {
		return ErrUnavailable
	}
	var verified struct{ Network route }
	if json.Unmarshal(res.Body, &verified) != nil || verified.Network != defaultRoute() {
		return ErrRequest
	}
	return nil
}
