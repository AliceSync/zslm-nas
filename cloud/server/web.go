package server

import (
	"embed"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/otpqr"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/web/static"
)

//go:embed ui/*
var ui embed.FS

func headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
}
func respond(w http.ResponseWriter, n int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(n)
	json.NewEncoder(w).Encode(v)
}
func reject(w http.ResponseWriter, n int, msg string) { respond(w, n, map[string]string{"error": msg}) }

func assets(w http.ResponseWriter, r *http.Request, panel bool) bool {
	if r.Method != "GET" && r.Method != "HEAD" {
		return false
	}
	var data []byte
	var name, mime string
	switch r.URL.Path {
	case "/":
		mime = "text/html; charset=utf-8"
		if panel {
			name = "admin.html"
		} else {
			name = "portal.html"
		}
	case "/site.css":
		name = "site.css"
		mime = "text/css; charset=utf-8"
	case "/portal.js":
		if panel {
			return false
		}
		name = "portal.js"
		mime = "text/javascript; charset=utf-8"
	case "/admin.js":
		if !panel {
			return false
		}
		name = "admin.js"
		mime = "text/javascript; charset=utf-8"
	case "/logo.svg":
		data = static.Logo
		mime = "image/svg+xml"
	case "/coast.png":
		data = static.Coast
		mime = "image/png"
		w.Header().Set("Cache-Control", "private, max-age=86400")
	default:
		return false
	}
	if name != "" {
		data, _ = ui.ReadFile("ui/" + name)
	}
	w.Header().Set("Content-Type", mime)
	w.Write(data)
	return true
}
func sameOrigin(r *http.Request, host string) bool {
	if r.TLS == nil || !protocol.Matches(r.Host, host) || r.URL.RawPath != "" || r.URL.RawQuery != "" {
		return false
	}
	name, _, _ := net.SplitHostPort(host)
	if r.TLS.ServerName != "" && !strings.EqualFold(r.TLS.ServerName, name) {
		return false
	}
	if r.Method == "GET" || r.Method == "HEAD" {
		return true
	}
	return r.Method == "POST" && r.Header.Get("Origin") == protocol.URL(host) && r.Header.Get("Content-Type") == "application/json" && r.Header.Get("X-ZSLM-NAS") == "1"
}

func (a *App) portal(w http.ResponseWriter, r *http.Request) {
	headers(w)
	if !sameOrigin(r, a.cfg.Name) {
		http.Error(w, "forbidden", 403)
		return
	}
	if assets(w, r, false) {
		return
	}
	if r.Method != "POST" || r.URL.Path != "/open" {
		http.NotFound(w, r)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !a.limits.allow(ip, "open", 20, time.Minute) {
		reject(w, 429, "请稍后再试")
		return
	}
	var q struct {
		Access string `json:"access"`
	}
	if secure.Decode(http.MaxBytesReader(w, r.Body, 512), &q) != nil || !protocol.ValidAccess(q.Access) {
		reject(w, 400, "请填写 26 位访问 ID")
		return
	}
	// Unknown and offline routes have the same shape. No account enumeration.
	target := net.JoinHostPort(q.Access+"."+a.cfg.Zone, a.store.port)
	a.store.mu.Lock()
	for _, d := range a.store.db.Devices {
		if d.Access == q.Access && d.Address != "" && a.store.ipRoutes[d.Address] {
			target = a.store.address(d)
			break
		}
	}
	a.store.mu.Unlock()
	respond(w, 200, map[string]string{"url": protocol.URL(target) + "/_relay/enter"})
}

type bucket struct {
	until time.Time
	count int
}
type limiter struct {
	mu       sync.Mutex
	attempts map[string]bucket
}

func newLimiter() *limiter { return &limiter{attempts: map[string]bucket{}} }
func (m *limiter) allow(ip, scope string, limit int, period time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	k := scope + "|" + ip
	b, ok := m.attempts[k]
	if !ok && len(m.attempts) >= 8192 {
		for key, b := range m.attempts {
			if !now.Before(b.until) {
				delete(m.attempts, key)
			}
		}
		if len(m.attempts) >= 8192 {
			return false
		}
	}
	if !now.Before(b.until) {
		b = bucket{until: now.Add(period)}
	}
	if b.count >= limit {
		return false
	}
	b.count++
	m.attempts[k] = b
	return true
}

type adminSession struct {
	key, ip, csrf, ref string
	start, last, mfa   time.Time
}
type panel struct {
	store        *Store
	cfg          Config
	mu           sync.Mutex
	sessions     map[string]*adminSession
	setupSecret  string
	setupUntil   time.Time
	rotateSecret string
	rotateUntil  time.Time
	rotateFor    string
	limit        *limiter
}

func newPanel(store *Store, c Config) *panel {
	return &panel{store: store, cfg: c, sessions: map[string]*adminSession{}, limit: newLimiter()}
}
func (p *panel) account() account {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	return p.store.db.Admin
}
func (p *panel) initialized() bool { return p.account().Name != "" }
func (p *panel) writeAccount(a account, event, ip string) error {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	actor := p.store.db.Admin.Name
	if actor == "" {
		actor = a.Name
	}
	p.store.db.Admin = a
	return p.store.saveLocked(Event{Action: event, Actor: actor, IP: ip})
}
func permitted(ip string, list []string) bool {
	if len(list) == 0 {
		return true
	}
	a, e := netip.ParseAddr(ip)
	if e != nil {
		return false
	}
	for _, item := range list {
		if n, err := netip.ParsePrefix(item); err == nil && n.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

const cookieName = "__Host-zslmnas-cloud"

func cookie(w http.ResponseWriter, token string, age int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
}
func (p *panel) session(r *http.Request, ip string) *adminSession {
	now := time.Now()
	for k, s := range p.sessions {
		if now.Sub(s.start) > 8*time.Hour || now.Sub(s.last) > 30*time.Minute {
			delete(p.sessions, k)
		}
	}
	c, e := r.Cookie(cookieName)
	if e != nil {
		return nil
	}
	s := p.sessions[secure.Digest(c.Value)]
	if s == nil || s.ip != ip {
		return nil
	}
	if r.Header.Get("X-Background") != "1" {
		s.last = now
	}
	return s
}

type adminInput struct {
	Change
	Password    string   `json:"password"`
	Code        string   `json:"code"`
	NewPassword string   `json:"newPassword"`
	NewCode     string   `json:"newCode"`
	Allow       []string `json:"allow"`
	Reference   string   `json:"reference"`
}

func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	headers(w)
	if !sameOrigin(r, p.cfg.AdminName) {
		http.Error(w, "forbidden", 403)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !permitted(ip, p.account().Allow) {
		http.Error(w, "forbidden", 403)
		return
	}
	if assets(w, r, true) {
		return
	}
	if r.URL.Path != "/api" {
		http.NotFound(w, r)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "none" && site != "same-origin" {
		http.Error(w, "forbidden", 403)
		return
	}
	var v adminInput
	if r.Method != "GET" && (r.Method != "POST" || secure.Decode(http.MaxBytesReader(w, r.Body, 8192), &v) != nil) {
		reject(w, 400, "请求格式无效")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.account()
	if !permitted(ip, a.Allow) {
		http.Error(w, "forbidden", 403)
		return
	}
	s := p.session(r, ip)
	now := time.Now()
	if r.Method == "GET" {
		if s != nil {
			respond(w, 200, p.view(s, a))
			return
		}
		out := map[string]any{"setup": a.Name == ""}
		if a.Name == "" && isLocal(r.RemoteAddr) {
			if p.setupSecret == "" || now.After(p.setupUntil) {
				p.setupSecret = secure.NewSecret()
				p.setupUntil = now.Add(10 * time.Minute)
			}
			out["secret"] = p.setupSecret
			out["qr"] = otpqr.Server(p.cfg.Name, p.setupSecret)
		}
		respond(w, 200, out)
		return
	}
	if v.Action == "setup" || v.Action == "login" {
		if !p.limit.allow(ip, "login", 10, 5*time.Minute) || !p.limit.allow("all", "auth", 60, time.Minute) {
			reject(w, 429, "登录尝试过多，请稍后再试")
			return
		}
		if v.Action == "setup" {
			if a.Name != "" || !isLocal(r.RemoteAddr) || p.setupSecret == "" || now.After(p.setupUntil) || !goodName(v.Name) {
				reject(w, 403, "请从本机刷新页面后设置")
				return
			}
			step, ok := secure.VerifyCode(p.setupSecret, v.Code, 0, now)
			if !ok {
				reject(w, 403, "请核对动态口令和时间")
				return
			}
			h, e := secure.NewPassword(v.Password)
			if e != nil {
				reject(w, 400, e.Error())
				return
			}
			a = account{Name: v.Name, Hash: h, OTP: p.setupSecret, LastStep: step}
			p.setupSecret = ""
		} else {
			step, ok := secure.VerifyCode(a.OTP, v.Code, a.LastStep, now)
			if !a.Hash.Check(v.Password) || !ok || v.Name != a.Name {
				p.logFailure("login-denied", ip, "")
				reject(w, 403, "账号、密码或动态口令无效，口令不可重复使用")
				return
			}
			a.LastStep = step
		}
		if p.writeAccount(a, v.Action, ip) != nil {
			reject(w, 503, "无法保存登录状态")
			return
		}
		for len(p.sessions) >= 16 {
			for k := range p.sessions {
				delete(p.sessions, k)
				break
			}
		}
		token := secure.Random(32)
		key := secure.Digest(token)
		p.sessions[key] = &adminSession{key, ip, secure.Random(24), secure.Random(8), now, now, now}
		cookie(w, token, 0)
		respond(w, 200, map[string]bool{"ok": true})
		return
	}
	if s == nil || !secure.Same(s.csrf, r.Header.Get("X-CSRF-Token")) {
		reject(w, 401, "请重新登录")
		return
	}
	if v.Action == "logout" {
		delete(p.sessions, s.key)
		cookie(w, "", -1)
		respond(w, 200, map[string]bool{"ok": true})
		return
	}
	if !p.limit.allow(ip, "mutate", 36, time.Minute) {
		reject(w, 429, "操作过于频繁")
		return
	}
	if !a.Hash.Check(v.Password) {
		p.logFailure("confirm-denied", ip, a.Name)
		reject(w, 403, "管理密码不正确")
		return
	}
	if now.Sub(s.mfa) > 5*time.Minute || v.Action == "account" || v.Action == "mfa-start" {
		step, ok := secure.VerifyCode(a.OTP, v.Code, a.LastStep, now)
		if !ok {
			p.logFailure("verify-denied", ip, a.Name)
			reject(w, 403, "请输入新的六位动态口令")
			return
		}
		a.LastStep = step
		if p.writeAccount(a, "verify", ip) != nil {
			reject(w, 503, "授权库无法写入")
			return
		}
		s.mfa = now
	}
	switch v.Action {
	case "session":
		for k, b := range p.sessions {
			if b.ref == v.Reference {
				delete(p.sessions, k)
			}
		}
		if p.writeAccount(a, "session", ip) != nil {
			reject(w, 503, "授权库无法写入")
			return
		}
	case "mfa-start":
		p.rotateSecret = secure.NewSecret()
		p.rotateUntil = now.Add(5 * time.Minute)
		p.rotateFor = s.key
		respond(w, 200, map[string]string{"secret": p.rotateSecret, "qr": otpqr.Server(p.cfg.Name, p.rotateSecret)})
		return
	case "account", "mfa-set":
		if v.Action == "account" {
			if !goodName(v.Name) || !validPrefixes(v.Allow) || !permitted(ip, v.Allow) {
				reject(w, 400, "账号或允许的网段无效，需保留当前来源")
				return
			}
			if v.NewPassword != "" {
				h, e := secure.NewPassword(v.NewPassword)
				if e != nil {
					reject(w, 400, e.Error())
					return
				}
				a.Hash = h
			}
			a.Name = v.Name
			a.Allow = v.Allow
		} else {
			step, ok := secure.VerifyCode(p.rotateSecret, v.NewCode, 0, now)
			if !ok || now.After(p.rotateUntil) || s.key != p.rotateFor {
				p.logFailure("verify-denied", ip, a.Name)
				reject(w, 403, "新动态口令无效")
				return
			}
			a.OTP = p.rotateSecret
			a.LastStep = step
			p.rotateSecret = ""
		}
		if p.writeAccount(a, v.Action, ip) != nil {
			reject(w, 503, "账户信息未保存")
			return
		}
		clear(p.sessions)
		cookie(w, "", -1)
	default:
		out, e := p.store.change(ip, v.Change)
		if e != nil {
			// Requests may contain arbitrary identifiers or secrets. Record only the authenticated operator.
			p.logFailure("change-denied", ip, a.Name)
			reject(w, 400, e.Error())
			return
		}
		respond(w, 200, out)
		return
	}
	respond(w, 200, map[string]bool{"ok": true})
}
func (p *panel) logFailure(action, ip, actor string) {
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	_ = p.store.saveLocked(Event{Action: action, Actor: actor, IP: ip})
}

type deviceView struct {
	Device
	URL     string `json:"url"`
	Pending string `json:"pending,omitempty"`
	Online  bool   `json:"online"`
	Since   int64  `json:"since,omitempty"`
	Active  int32  `json:"active"`
	RX      uint64 `json:"rx"`
	TX      uint64 `json:"tx"`
}

func (p *panel) view(sess *adminSession, a account) map[string]any {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	list := make([]deviceView, 0, len(s.db.Devices))
	for _, d := range s.db.Devices {
		view := deviceView{Device: d, URL: protocol.URL(s.address(d))}
		view.Tokens = []Token{}
		for _, t := range d.Tokens {
			if !live(t, now.Unix()) {
				if d.Current == t.ID {
					view.Current = ""
				}
				continue
			}
			t.Verify = ""
			view.Tokens = append(view.Tokens, t)
		}
		if cand, ok := s.candidates[d.ID]; ok && now.Sub(cand.At) < 5*time.Minute {
			view.Pending = cand.Key
		}
		if l := s.online[d.ID]; s.allowedLocked(l) {
			view.Online = true
			view.Since = l.since.Unix()
			view.Active = l.flows.Load()
			view.RX = l.rx.Load()
			view.TX = l.tx.Load()
		}
		list = append(list, view)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	sessions := []map[string]any{}
	for _, item := range p.sessions {
		sessions = append(sessions, map[string]any{"reference": item.ref, "ip": item.ip, "since": item.start.Unix(), "self": item == sess})
	}
	return map[string]any{"account": a.Name, "allow": a.Allow, "ip": sess.ip, "csrf": sess.csrf, "sessions": sessions, "devices": list, "events": append([]Event(nil), s.db.Log...), "version": protocol.Version, "server": p.cfg.Name, "zone": p.cfg.Zone, "pin": protocol.Fingerprint(p.cfg.Site.Leaf.Raw), "expires": p.cfg.Site.Leaf.NotAfter.Unix(), "stopped": s.broken, "mfaUntil": sess.mfa.Add(5 * time.Minute).Unix(), "keyExchange": "X25519MLKEM768"}
}
