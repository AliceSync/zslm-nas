// Package ports owns the NAS HTTPS and redirect listeners. A change is
// published only after a local administrator confirms via the new listener.
package ports

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const trialTime = 2 * time.Minute

type Config struct {
	Port     int  `json:"port"`
	HTTPPort int  `json:"httpPort,omitempty"`
	From443  bool `json:"from443"`
}

func (c Config) RedirectPort() int {
	if c.HTTPPort == 0 {
		return 80
	}
	return c.HTTPPort
}

func (c Config) validate() error {
	if p := c.RedirectPort(); p == c.Port || p == 2022 || p != 80 && (p < 1024 || p > 65535) {
		return errors.New("HTTP 跳转端口须为 80 或 1024 至 65535，不能与 HTTPS 或 SFTP 冲突")
	}
	if c.Port == 2022 {
		return errors.New("端口 2022 预留给独立 SFTP 服务")
	}
	if c.Port != 443 && (c.Port < 1024 || c.Port > 65535) || c.Port == 443 && c.From443 {
		return errors.New("请选择 443 或 1024 至 65535 的 HTTPS 端口，默认端口无需额外跳转")
	}
	return nil
}

type Status struct {
	Config
	Trial                *Config   `json:"trial,omitempty"`
	TrialHTTPUnavailable bool      `json:"trialHTTPUnavailable,omitempty"`
	TrialID              string    `json:"trialId,omitempty"`
	Deadline             time.Time `json:"deadline,omitzero"`
	HTTP                 bool      `json:"http"`
	Warning              string    `json:"warning,omitempty"`
}
type endpoint struct {
	net.Listener
	server *http.Server
	plain  bool
}
type Manager struct {
	mu      sync.RWMutex
	file    string
	host    string
	cert    *secure.WebTLS
	app     http.Handler
	active  map[int]*endpoint
	status  Status
	timer   *time.Timer
	closed  bool
	errs    chan error
	changed chan struct{}
	listen  func(int) (net.Listener, error)
}

func New(dir string, cert *secure.WebTLS) *Manager {
	h, _ := os.Hostname()
	return &Manager{file: filepath.Join(dir, "entrance.json"), cert: cert, host: h,
		active: make(map[int]*endpoint), errs: make(chan error, 1), changed: make(chan struct{}, 1),
		listen: func(port int) (net.Listener, error) { return net.Listen("tcp", ":"+strconv.Itoa(port)) }}
}

func (m *Manager) Start(app http.Handler) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.app != nil {
		return os.ErrInvalid
	}
	m.app = app
	c := Config{Port: 443}
	if err := secure.LoadBounded(m.file, &c, 64<<10); err != nil && !os.IsNotExist(err) || c.validate() != nil {
		c = Config{Port: 443}
		m.status.Warning = "入口设置损坏，已临时采用默认配置。请重新保存管理端口。"
	}
	if err := m.bind(c.Port); err != nil {
		wanted := c.Port
		var fallback int
		for _, port := range []int{443, 8443, 9443, 10443} {
			if port != wanted && m.bind(port) == nil {
				fallback = port
				break
			}
		}
		if fallback == 0 {
			return fmt.Errorf("管理端口和备用 HTTPS 端口均不可用: %w", err)
		}
		c.Port, c.From443 = fallback, false
		if c.RedirectPort() == fallback {
			c.HTTPPort = 80
		}
		m.status.Warning = fmt.Sprintf("端口 %d 不可用，正在临时使用 HTTPS %d。请检查端口占用并重新保存设置。", wanted, fallback)
		log.Print(m.status.Warning)
	}
	if c.From443 {
		if err := m.bind(443); err != nil {
			c.From443 = false
			m.status.Warning = "443 端口被占用，未启动 HTTPS 跳转。"
		}
	}
	m.status.Config = c
	if err := m.listenPort(c.RedirectPort(), true); err != nil {
		m.status.Warning = strings.TrimSpace(m.status.Warning + " " + fmt.Sprintf("HTTP %d 被占用，跳转未启用。", c.RedirectPort()))
		log.Print(m.status.Warning)
	} else {
		m.status.HTTP = true
	}
	return nil
}

func (m *Manager) Errors() <-chan error     { return m.errs }
func (m *Manager) Changed() <-chan struct{} { return m.changed }
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.status
	if s.Trial != nil {
		t := *s.Trial
		s.Trial = &t
	}
	return s
}

func (m *Manager) bind(p int) error { return m.listenPort(p, false) }
func (m *Manager) listenPort(p int, plain bool) error {
	if current := m.active[p]; current != nil {
		if current.plain != plain {
			return errors.New("新端口正在用于另一种协议，请先换用空闲端口")
		}
		return nil
	}
	l, err := m.listen(p)
	if err != nil {
		return fmt.Errorf("无法监听 TCP %d，请检查是否已被占用", p)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10}
	ep := &endpoint{l, srv, plain}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		s := m.status
		active := m.active[p] == ep && !m.closed
		m.mu.RUnlock()
		if !active {
			http.Error(w, "入口已关闭", http.StatusServiceUnavailable)
			return
		}
		// A cleartext listener can never serve management traffic, even
		// during concurrent changes to both ports.
		if plain {
			if p == s.RedirectPort() {
				m.redirect(w, r, s.Port)
				return
			}
			if s.Trial != nil && p == s.Trial.RedirectPort() {
				m.redirect(w, r, s.Trial.Port)
				return
			}
			http.NotFound(w, r)
			return
		}
		if p == s.Port || s.Trial != nil && p == s.Trial.Port {
			m.app.ServeHTTP(w, r)
			return
		}
		if p == 443 && s.From443 {
			m.redirect(w, r, s.Port)
			return
		}
		http.NotFound(w, r)
	})
	if !plain {
		srv.TLSConfig = m.cert.Config()
	}
	m.active[p] = ep
	go func() {
		var err error
		if plain {
			err = srv.Serve(l)
		} else {
			err = srv.ServeTLS(l, "", "")
		}
		m.mu.RLock()
		active := m.active[p] == ep && !m.closed
		m.mu.RUnlock()
		if active {
			select {
			case m.errs <- err:
			default:
			}
		}
	}()
	return nil
}

// Limit redirection to safe navigation. Never forward credentials or accept a
// redirect target via Host, forwarded headers, an absolute URI or a query.
func (m *Manager) redirect(w http.ResponseWriter, r *http.Request, port int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != "GET" && r.Method != "HEAD" {
		http.Error(w, "HTTPS required", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" {
		http.Error(w, "Bad request", 400)
		return
	}
	local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok {
		http.Error(w, "Bad request", 400)
		return
	}
	name := local.IP.String()
	h, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		h = strings.Trim(r.Host, "[]")
	}
	// Preserve verified DNS names and the machine hostname, e.g. nas.local.
	h = strings.ToLower(h)
	if h != "" && len(h) <= 253 && strings.IndexFunc(h, func(c rune) bool { return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') }) < 0 {
		if _, e := netip.ParseAddr(h); e != nil && (strings.EqualFold(h, m.host) || strings.EqualFold(h, m.host+".local") || h == "localhost" && local.IP.IsLoopback() || m.cert.Pair().Leaf != nil && m.cert.Pair().Leaf.VerifyHostname(h) == nil) {
			name = h
		}
	}
	if port != 443 {
		name = net.JoinHostPort(name, strconv.Itoa(port))
	} else if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	w.Header().Set("Location", "https://"+name+"/")
	w.WriteHeader(http.StatusTemporaryRedirect)
}

func (m *Manager) Try(c Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// HTTPS-only requests leave an existing custom HTTP redirect intact.
	if c.HTTPPort == 0 {
		c.HTTPPort = m.status.HTTPPort
	}
	if err := c.validate(); err != nil {
		return err
	}
	if m.closed || m.app == nil {
		return os.ErrClosed
	}
	if m.status.Trial != nil {
		return errors.New("请先确认或取消现有的端口试用")
	}
	if err := m.bind(c.Port); err != nil {
		return err
	}
	if c.From443 {
		if err := m.bind(443); err != nil {
			m.prune()
			return err
		}
	}
	if err := m.listenPort(c.RedirectPort(), true); err != nil {
		if c.RedirectPort() != m.status.RedirectPort() || m.status.HTTP {
			m.prune()
			return err
		}
		// An already unavailable redirect must not prevent recovery of HTTPS.
		m.status.TrialHTTPUnavailable = true
	}
	m.status.Trial = &c
	m.status.TrialID = secure.Random(16)
	m.status.Deadline = time.Now().Add(trialTime)
	m.signal()
	m.timer = time.AfterFunc(trialTime, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.status.Trial == &c && !m.closed {
			m.finish()
		}
	})
	return nil
}

// An old settings tab must never confirm or cancel a later trial, even
// if another administrator chose the same port with different redirects.
func (m *Manager) Confirm(localPort int, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.status.Trial == nil || m.status.TrialID != id || time.Now().After(m.status.Deadline) {
		return errors.New("本轮端口试用已失效，请重新打开设置")
	}
	if m.status.Trial.Port != localPort {
		return errors.New("请在两分钟内通过新端口打开本机管理页面并确认")
	}
	if err := secure.Save(m.file, m.status.Trial); err != nil {
		return err
	}
	m.status.Config = *m.status.Trial
	m.status.HTTP = !m.status.TrialHTTPUnavailable
	m.status.Warning = ""
	if !m.status.HTTP {
		m.status.Warning = fmt.Sprintf("HTTP %d 被占用，跳转未启用。", m.status.RedirectPort())
	}
	m.finish()
	return nil
}
func (m *Manager) signal() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}
func (m *Manager) Cancel(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.status.Trial == nil || m.status.TrialID != id {
		return errors.New("本轮端口试用已失效，请重新打开设置")
	}
	m.finish()
	return nil
}
func (m *Manager) finish() {
	m.timer.Stop()
	m.status.Trial = nil
	m.status.TrialHTTPUnavailable = false
	m.status.TrialID = ""
	m.status.Deadline = time.Time{}
	m.prune()
	m.signal()
}
func (m *Manager) prune() {
	for p, ep := range m.active {
		if p == m.status.RedirectPort() && m.status.HTTP || p == m.status.Port || p == 443 && m.status.From443 {
			continue
		}
		delete(m.active, p)
		ep.Listener.Close()
		go retire(ep)
	}
}
func retire(ep *endpoint) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := ep.server.Shutdown(ctx); err != nil {
		ep.server.Close()
	}
}
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	if m.timer != nil {
		m.timer.Stop()
	}
	eps := m.active
	m.active = nil
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, ep := range eps {
		ep.Listener.Close()
		wg.Go(func() { retire(ep) })
	}
	wg.Wait()
}
