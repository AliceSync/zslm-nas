package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type pullProxy struct {
	uid     int
	request Request
	profile netcfg.Profile
	slots   chan struct{}
	fail    func(string)
}

func (p *pullProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if local.UID(r) != p.uid {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.Method == "GET" && r.RequestURI == "/request" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p.request)
		return
	}
	host, port, e := net.SplitHostPort(r.Host)
	if e != nil || !netcfg.Host(host) || !netcfg.Port(port) || r.Method != "CONNECT" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "blocked", 403)
		return
	}
	// Redirects and token endpoints get public HTTPS only. A separately
	// registered private registry is the sole exception, on its exact port.
	registry := p.request.Registry
	if !strings.Contains(registry, ":") {
		registry += ":443"
	}
	exact := strings.EqualFold(r.Host, registry)
	if !exact && port != "443" {
		http.Error(w, "blocked", 403)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "busy", 503)
		return
	}
	own, e := net.InterfaceAddrs()
	if e != nil {
		http.Error(w, "internal error", 500)
		return
	}
	ctx, done := context.WithTimeout(r.Context(), 25*time.Second)
	defer done()
	upstream, e := p.profile.DialChecked(ctx, r.Host, func(ip netip.Addr) bool {
		for _, a := range own {
			if n, err := netip.ParsePrefix(a.String()); err == nil && n.Addr().Unmap() == ip {
				return false
			}
		}
		return netcfg.Public(ip) || exact && ip.IsPrivate() && !builtin(p.request.Registry)
	})
	if e != nil {
		reason := "仓库或代理连接失败"
		if errors.Is(e, netcfg.ErrDNS) {
			reason = "仓库域名解析失败"
		}
		if errors.Is(e, netcfg.ErrPolicy) {
			reason = "网络策略禁止该仓库地址"
		}
		p.fail(reason)
		http.Error(w, "gateway", 502)
		return
	}
	defer upstream.Close()
	down, b, e := http.NewResponseController(w).Hijack()
	if e != nil {
		return
	}
	defer down.Close()
	if _, e = io.WriteString(down, "HTTP/1.1 200 Connection Established\r\n\r\n"); e == nil {
		tunnel(down, b.Reader, upstream)
	}
}
func builtin(reg string) bool {
	for _, v := range defaults {
		if v == reg {
			return true
		}
	}
	return false
}
func tunnel(a net.Conn, in io.Reader, b net.Conn) {
	t := time.Now().Add(60 * time.Minute)
	_ = a.SetDeadline(t)
	_ = b.SetDeadline(t)
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(b, in); _ = b.Close() }()
	_, _ = io.Copy(a, b)
	_ = a.Close()
	<-done
}

// This subcommand runs as a separate Debian service, with no host network
// interfaces, Docker socket, proxy credentials, ambient login or user pools.
func CopyWorker(ctx context.Context) error {
	cli := local.Client(pullSocket)
	req, e := http.NewRequestWithContext(ctx, "GET", "http://local/request", nil)
	if e != nil {
		return e
	}
	res, e := cli.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	var job Request
	if res.StatusCode != 200 || secure.Decode(io.LimitReader(res.Body, 8192), &job) != nil {
		return os.ErrPermission
	}
	ref, e := job.reference([]string{job.Registry})
	if e != nil {
		return e
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer l.Close()
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				upstream, err := local.Dial(child, pullSocket)
				if err != nil {
					return
				}
				defer upstream.Close()
				if local.PeerUID(upstream) != 0 {
					return
				}
				tunnel(c, c, upstream)
			}()
		}
	}()
	proxy := "http://" + l.Addr().String()
	cmd := exec.CommandContext(ctx, pullProgram, "copy", "--src-no-creds", "--dest-no-creds", "--src-tls-verify=true", "--retry-times", "1", "docker://"+job.source(ref), "docker-archive:"+cache+"/tmp/image.tar:"+ref)
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/usr/sbin", "HOME=/nonexistent", "TMPDIR=" + cache + "/tmp", "HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy, "NO_PROXY="}
	cmd.Dir = cache + "/tmp"
	cmd.WaitDelay = 3 * time.Second
	var errLog reasonWriter
	cmd.Stderr = &errLog
	if e = cmd.Run(); e != nil {
		return errors.New("Docker 镜像下载失败 · " + errLog.classify())
	}
	return nil
}

// Do not journal registry-controlled bodies, signed query strings or tokens.
type reasonWriter struct{ last string }

func (w *reasonWriter) Write(b []byte) (int, error) {
	data := w.last + string(b[:min(len(b), 16384)])
	w.last = data[max(0, len(data)-16384):]
	return len(b), nil
}
func (w *reasonWriter) classify() string {
	s := strings.ToLower(w.last)
	for _, p := range [][2]string{{"certificate", "TLS 证书未通过验证"}, {"unauthorized", "仓库需要授权"}, {"denied", "拒绝访问"}, {"no space", "空间不足"}, {"rate limit", "仓库限流"}, {"manifest unknown", "未找到版本"}, {"digest did not match", "摘要不符"}, {"architecture", "无兼容架构"}, {"timeout", "连接超时"}} {
		if strings.Contains(s, p[0]) {
			return p[1]
		}
	}
	return "请检查镜像地址、系统日志和网络设置"
}
