package addon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

var assetNames = []string{"index.html", "style.css", "favicon.svg", "app.js", "dialogs.js", "permissions.js", "editor.js", "ui.js", "subscriptions.js", "signing.js", "network.js", "credentials.js", "notifications.js", "run.js", "templates.js", "signing-presets.js"}

type provider struct {
	addr, key string
	client    *http.Client
}

// The upstream supports ephemeral TCP loopback only. Bind authorization
// to the kernel's *connected* socket owner, not merely to a reusable port.
// A replacement listener under a different identity receives no HTTP bytes.
func connectedOwner(in io.Reader, clientPort, serverPort, uid int) bool {
	localAddr, remote := fmt.Sprintf("0100007F:%04X", serverPort), fmt.Sprintf("0100007F:%04X", clientPort)
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) > 9 && fields[1] == localAddr && fields[2] == remote && fields[3] == "01" {
			return fields[7] == strconv.Itoa(uid) && fields[9] != "0"
		}
	}
	return false
}
func ownTCP(ctx context.Context, c net.Conn) bool {
	client, a := c.LocalAddr().(*net.TCPAddr)
	server, b := c.RemoteAddr().(*net.TCPAddr)
	if !a || !b || !client.IP.Equal(net.IPv4(127, 0, 0, 1)) || !server.IP.Equal(client.IP) {
		return false
	}
	// accept(2) can lag the handshake briefly. A SYN queue entry has no
	// accepted socket inode, so never trust it even if its uid field matches.
	for i := 0; i < 7; i++ {
		f, err := os.Open("/proc/self/net/tcp")
		if err != nil {
			return false
		}
		ok := connectedOwner(io.LimitReader(f, 16<<20), client.Port, server.Port, os.Geteuid())
		f.Close()
		if ok {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Duration(2<<i) * time.Millisecond):
		}
	}
	return false
}
func newProvider(addr, key string) *provider {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
			if target != addr {
				return nil, ErrRequest
			}
			d := net.Dialer{Timeout: 3 * time.Second}
			c, e := d.DialContext(ctx, "tcp4", addr)
			if e != nil {
				return nil, ErrUnavailable
			}
			if !ownTCP(ctx, c) {
				c.Close()
				return nil, ErrUnavailable
			}
			return c, nil
		}, MaxConnsPerHost: 5, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second, DisableCompression: true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &provider{addr, key, &http.Client{Transport: tr, Timeout: 130 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (p *provider) assets(ctx context.Context, v Release) ([]byte, error) {
	m := make(map[string]string, len(assetNames))
	left := int64(bundleLimit)
	for _, name := range assetNames {
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+p.addr+"/"+name, nil)
		if err != nil {
			return nil, ErrRequest
		}
		resp, err := p.client.Do(req)
		if err != nil {
			return nil, ErrUnavailable
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, left+1))
		resp.Body.Close()
		left -= int64(len(b))
		if err != nil || resp.StatusCode != 200 || left < 0 {
			return nil, ErrDigest
		}
		m[name] = string(b)
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > bundleLimit || digest(raw) != v.UIHash {
		return nil, ErrDigest
	}
	return raw, nil
}
func (p *provider) call(ctx context.Context, v Request) (Response, error) {
	if _, e := v.Route(); e != nil {
		return Response{}, e
	}
	if v.Method == "PUT" && v.Path == "/api/settings" {
		b, err := managedSettings([]byte(v.Body))
		if err != nil {
			return Response{}, err
		}
		v.Body = string(b)
	}
	req, e := http.NewRequestWithContext(ctx, v.Method, "http://"+p.addr+v.Path, strings.NewReader(v.Body))
	if e != nil || req.Host != p.addr {
		return Response{}, ErrRequest
	}
	if v.ETag != "" {
		req.Header.Set("If-None-Match", v.ETag)
	}
	if v.Method != "GET" {
		typ := "application/json"
		if v.Path == "/api/capture" {
			typ = "text/plain; charset=utf-8"
		}
		req.Header.Set("Content-Type", typ)
	}
	req.Header.Set("Authorization", "Bearer "+p.key)
	resp, e := p.client.Do(req)
	if e != nil {
		return Response{}, ErrUnavailable
	}
	defer resp.Body.Close()
	body, e := io.ReadAll(io.LimitReader(resp.Body, replyLimit+1))
	out := Response{resp.StatusCode, resp.Header.Get("ETag"), body}
	if e != nil || !out.valid() {
		return Response{}, ErrUnavailable
	}
	return out, nil
}
func (p *provider) handler(uid int, bundle []byte) http.Handler {
	capacity := make(chan struct{}, 4)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if local.UID(r) != uid || r.Method != "POST" || r.Host != "local" || r.URL.RawQuery != "" || r.URL.RawPath != "" {
			w.WriteHeader(403)
			return
		}
		select {
		case capacity <- struct{}{}:
			defer func() { <-capacity }()
		default:
			w.WriteHeader(429)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/usage":
			var f syscall.Statfs_t
			if syscall.Statfs(taskRoot, &f) != nil || f.Bsize <= 0 || f.Bavail > f.Blocks || f.Blocks > uint64(Quota)/uint64(f.Bsize) {
				w.WriteHeader(503)
				return
			}
			_ = json.NewEncoder(w).Encode(Usage{(f.Blocks - f.Bavail) * uint64(f.Bsize), f.Blocks * uint64(f.Bsize)})
		case "/bundle":
			w.Write(bundle)
		case "/request":
			var v Request
			if secure.Decode(http.MaxBytesReader(w, r.Body, EnvelopeLimit), &v) != nil {
				w.WriteHeader(400)
				return
			}
			out, e := p.call(r.Context(), v)
			if e != nil {
				if errors.Is(e, ErrRequest) {
					w.WriteHeader(400)
				} else {
					w.WriteHeader(503)
				}
				return
			}
			enc := json.NewEncoder(w)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(out)
		default:
			w.WriteHeader(404)
		}
	})
}
