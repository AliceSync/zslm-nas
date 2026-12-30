package web

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/loginguard"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/otpqr"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	sessionIdle = 30 * time.Minute
	sessionMax  = 12 * time.Hour
	demoUser    = "alice"
)

var (
	errAuth    = errors.New("账户、密码或动态口令不正确")
	errExpired = errors.New("登录已失效，请重新登录")
	errSlow    = errors.New("尝试次数过多，请稍后再试")
)

type session struct {
	ID           string
	User         string
	Admin        bool
	Role         string
	CSRF         string
	Revision     uint64
	Start        time.Time
	Touch        time.Time
	Scope        string
	PendingMFA   string
	PendingUntil time.Time
}
type counter struct {
	count int
	until time.Time
}

type auth struct {
	mu       sync.Mutex
	active   map[string]session
	throttle map[string]counter
	hashing  chan struct{}
	dummy    secure.Password
}

func (a *auth) init() {
	a.hashing = make(chan struct{}, 4)
	a.active = map[string]session{}
	a.throttle = map[string]counter{}
	// A comparable amount of work is performed for unknown users.
	a.dummy = secure.Password{Salt: secure.Random(16), Sum: secure.Random(32), Iterations: 600000}
}
func (a *auth) allow(key string, max int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	c, ok := a.throttle[key]
	if !ok && len(a.throttle) >= 4096 {
		return false
	}
	if c.until.Before(now) {
		c = counter{until: now.Add(5 * time.Minute)}
	}
	if c.count >= max {
		return false
	}
	c.count++
	a.throttle[key] = c
	return true
}
func (a *auth) reset(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.throttle, key)
}
func (a *auth) check(h secure.Password, p string) bool {
	valid, _ := a.validatePassword(h, p)
	return valid
}
func (a *auth) validatePassword(h secure.Password, p string) (valid, busy bool) {
	select {
	case a.hashing <- struct{}{}:
		defer func() { <-a.hashing }()
		return h.Check(p), false
	default:
		return false, true
	}
}

func ip(r *http.Request) string {
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	if parsed, e := netip.ParseAddr(addr); e == nil {
		addr = parsed.Unmap().WithZone("").String()
	}
	if remoteLease(r) != nil {
		return "relay/" + addr
	}
	return addr
}

func (s *Server) cookieName() string {
	if s.demo {
		return "zslmnas-demo"
	}
	return "__Host-zslmnas"
}
func (s *Server) issue(w http.ResponseWriter, r *http.Request, name string, u model.Account) session {
	now := time.Now()
	token := secure.Random(32)
	sess := session{Scope: remoteScope(r), ID: secure.Digest(token), User: name, Role: u.Role, Admin: u.Role == "admin", Revision: u.Revision, CSRF: secure.Random(24), Start: now, Touch: now}
	s.auth.mu.Lock()
	for len(s.auth.active) >= 512 {
		oldest := now.Add(time.Minute)
		var key string
		for id, x := range s.auth.active {
			if x.Touch.Before(oldest) {
				key = id
				oldest = x.Touch
			}
		}
		delete(s.auth.active, key)
	}
	s.auth.active[sess.ID] = sess
	s.auth.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: token, Path: "/", HttpOnly: true, Secure: !s.demo, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionMax.Seconds())})
	return sess
}

func (s *Server) valid(id string, touch bool) (session, bool) {
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	a, ok := s.auth.active[id]
	if !ok {
		return session{}, false
	}
	u, exists := s.store.Snapshot().Users[a.User]
	if !exists || u.Disabled || u.Revision != a.Revision || u.Role != a.Role || time.Since(a.Start) > sessionMax || time.Since(a.Touch) > sessionIdle {
		delete(s.auth.active, id)
		return session{}, false
	}
	if touch {
		a.Touch = time.Now()
		s.auth.active[id] = a
	}
	return a, true
}
func (s *Server) current(r *http.Request, touch bool) (session, bool) {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return session{}, false
	}
	a, ok := s.valid(secure.Digest(c.Value), false)
	if !ok || a.Scope != remoteScope(r) {
		return session{}, false
	}
	if touch {
		return s.valid(a.ID, true)
	}
	return a, true
}

func (s *Server) sweep() {
	s.codes.sweep()
	s.auth.mu.Lock()
	for k, c := range s.auth.throttle {
		if time.Now().After(c.until) {
			delete(s.auth.throttle, k)
		}
	}
	for k, a := range s.auth.active {
		if time.Since(a.Touch) > sessionIdle || time.Since(a.Start) > sessionMax {
			delete(s.auth.active, k)
		}
	}
	s.auth.mu.Unlock()
	live := func(id string) bool { _, ok := s.valid(id, false); return ok }
	s.hub.Sweep(live)
	if s.uploads != nil {
		s.uploads.Sweep(live)
	}
}
func (s *Server) logout(w http.ResponseWriter, a session) {
	s.auth.mu.Lock()
	delete(s.auth.active, a.ID)
	s.auth.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", HttpOnly: true, Secure: !s.demo, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.sweep()
}

func (s *Server) identity(r *http.Request, a session) map[string]any {
	data := map[string]any{"demo": s.demo, "setup": len(s.store.Snapshot().Users) == 0, "version": Version, "managed": s.managed, "remote": a.Scope != ""}
	if a.ID == "" {
		data["captcha"] = s.guard.Captcha()
	}
	if a.ID != "" {
		u := s.store.Snapshot().Users[a.User]
		data["user"] = a.User
		if r.TLS != nil {
			data["transport"] = tls.VersionName(r.TLS.Version) + " · " + r.TLS.CurveID.String() + " · " + r.Proto
		}
		if a.Admin && s.managed {
			data["ssh"] = appliance.Login(a.User)
			data["separateSSH"] = u.SeparateSSH
			data["pendingSSH"] = u.PendingSSH
		}
		data["role"] = a.Role
		data["ports"] = s.ports != nil && a.Admin && a.Scope == ""
		data["downloads"] = u.CanDownload()
		data["csrf"] = a.CSRF
		data["mfa"] = u.MFA != "" || u.EmailOTP
		data["emailOTP"] = u.EmailOTP
		data["avatar"] = s.hasAvatar(a.User)
		now := time.Now()
		data["dav"] = u.HasDAV(now)
		devices := []map[string]any{}
		for _, t := range u.DAV {
			devices = append(devices, map[string]any{"id": t.ID, "label": t.Label, "root": t.Root, "mode": t.Mode, "created": t.Created, "expires": t.Expires, "active": t.Active(now)})
		}
		data["devices"] = devices
	}
	return data
}

type credential struct {
	Challenge      string `json:"challenge"`
	SystemPassword string `json:"systemPassword"`
	PublicKey      string `json:"publicKey"`
	User           string `json:"user"`
	Password       string `json:"password"`
	OTP            string `json:"otp"`

	Demo    bool              `json:"demo"`
	Captcha loginguard.Answer `json:"captcha,omitempty"`
}

func (s *Server) checkAccount(r *http.Request, name string, promotion bool) error {
	if err := appliance.CheckName(name); err != nil {
		return err
	}
	if !s.managed {
		return nil
	}
	op := "check-new"
	if promotion {
		op = "check-promotion"
	}
	_, err := s.osCall(r.Context(), op, name)
	return err
}

func (s *Server) setup(r *http.Request, in credential) error {
	// Serialize the first write, including password hashing. Only a complete,
	// valid submission can win. Viewing the form never reserves a device.
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.demo {
		return os.ErrPermission
	}
	if len(s.store.Snapshot().Users) > 0 {
		return model.ErrClaimed
	}
	if err := s.checkAccount(r, in.User, false); err != nil {
		return err
	}
	if s.managed {
		if in.SystemPassword == "" {
			in.SystemPassword = in.Password
		}
		if _, err := appliance.Credentials(in.SystemPassword, in.PublicKey); err != nil {
			return err
		}
	}
	pw, e := secure.NewPassword(in.Password)
	if e != nil {
		return e
	}
	return s.store.Update(func(d *model.State) error {
		if len(d.Users) > 0 {
			return model.ErrClaimed
		}
		d.Users[in.User] = model.Account{Password: pw, Role: "admin", Revision: 1, PendingSSH: s.managed}
		return nil
	})
}

func (s *Server) verifyOTP(name, code string, revision uint64) error {
	return s.store.Update(func(d *model.State) error {
		u := d.Users[name]
		if u.Disabled || (u.MFA == "" && !u.EmailOTP) || u.Revision != revision {
			return errAuth
		}
		if step, ok := secure.VerifyCode(u.MFA, code, u.LastStep, time.Now()); ok {
			u.LastStep = step
		} else {
			idx := slices.Index(u.Recovery, secure.Digest(code))
			if idx < 0 {
				return errAuth
			}
			u.Recovery = slices.Delete(u.Recovery, idx, idx+1)
		}
		d.Users[name] = u
		return nil
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) (any, error) {
	var in credential
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	key := "login:" + ip(r)
	setup := r.URL.Path == "/api/setup"
	if !setup {
		if err := s.guard.Check(ip(r), true); err != nil {
			return nil, err
		}
		// Independent ceiling for CPU work, including allowlisted clients.
		if !s.auth.allow(key, 90) {
			return nil, errSlow
		}
	}
	if s.demo && in.Demo {
		in.User = demoUser
	}
	auditName := in.User
	if !model.Name(auditName) {
		auditName = "unknown"
	}
	ok := false
	op := "登录"
	if remoteScope(r) != "" {
		op = "中继登录"
		if !s.auth.allow("remote-total", 100) || !s.auth.allow("remote-user:"+secure.Digest(in.User), 24) {
			return nil, errSlow
		}
	}
	defer func() { s.audit.record(auditName, ip(r), op, "", ok) }()
	if r.URL.Path == "/api/setup" {
		op = "初始化"
		if e := s.setup(r, in); e != nil {
			return nil, e
		}
	}
	u, found := s.store.Snapshot().Users[in.User]
	// Successful setup has just derived and stored this credential. Running
	// a second password check could strand its owner before system account
	// activation if concurrent logins have filled all password workers.
	if r.URL.Path != "/api/setup" && !(s.demo && in.Demo) {
		failed := func(err error) error {
			if s.guard.Failure(ip(r)) {
				s.audit.record(auditName, ip(r), "登录自动封禁", "", false)
				return loginguard.ErrBlocked
			}
			return err
		}
		if err := s.guard.Verify(ip(r), remoteScope(r), in.User, u.Revision, in.OTP != "", in.Captcha); err != nil {
			if errors.Is(err, loginguard.ErrCaptcha) {
				return nil, failed(err)
			}
			return nil, err
		}
		resume := func() (string, error) { return s.guard.Continue(ip(r), remoteScope(r), in.User, u.Revision) }
		h := u.Password
		if !found {
			h = s.auth.dummy
		}
		valid, busy := s.auth.validatePassword(h, in.Password)
		if busy {
			return nil, errSlow
		}
		if !valid || !found || u.Disabled {
			return nil, failed(errAuth)
		}
		if u.EmailOTP {
			key := mailBinding{in.User, remoteScope(r), "login", u.Revision}
			if in.OTP == "" {
				op = "等待邮箱验证"
				id, err := s.challenge(r.Context(), key, s.inbox.Profile(in.User).Mail, "登录验证")
				ok = err == nil
				next, e := resume()
				if e != nil {
					return nil, e
				}
				return map[string]any{"needOTP": true, "emailOTP": true, "challenge": id, "sent": ok, "continuation": next}, nil
			}
			_, valid := s.codes.accept(key, in.Challenge, in.OTP)
			if !valid && (len(in.OTP) != 20 || s.verifyOTP(in.User, in.OTP, u.Revision) != nil) {
				return nil, failed(errAuth)
			}
		} else if u.MFA != "" {
			if in.OTP == "" {
				op = "等待动态口令"
				ok = true
				next, e := resume()
				if e != nil {
					return nil, e
				}
				return map[string]any{"needOTP": true, "continuation": next}, nil
			}
			if e := s.verifyOTP(in.User, in.OTP, u.Revision); e != nil {
				return nil, failed(errAuth)
			}
		}
	}
	if !found || u.Disabled {
		return nil, errAuth
	}
	if old, yes := s.current(r, false); yes {
		s.logout(w, old)
	}
	if !setup {
		if err := s.guard.Check(ip(r), true); err != nil {
			return nil, err
		}
		s.guard.Success(ip(r))
	}
	sess := s.issue(w, r, in.User, u)
	s.auth.reset(key)
	if remoteScope(r) != "" {
		s.auth.reset("remote-user:" + secure.Digest(in.User))
	}
	ok = true
	result := s.identity(r, sess)
	if s.managed && u.Role == "admin" && u.PendingSSH && !in.Demo {
		secret, key, action := in.Password, "", "sync"
		if r.URL.Path == "/api/setup" {
			action = "activate"
			key = in.PublicKey
			if in.SystemPassword != "" {
				secret = in.SystemPassword
			}
		}
		_, err := s.activate(sess, action, secret, key, true)
		s.audit.record(sess.User, ip(r), "开通管理员登录", appliance.Login(sess.User), err == nil)
		result = s.identity(r, sess)
		if err != nil {
			result["systemError"] = "网页已登录。SSH 账户未就绪，请在系统管理中重试。" + err.Error()
		}
	}
	return result, nil
}

func (s *Server) alive(a session) error {
	if _, ok := s.valid(a.ID, false); !ok {
		return errExpired
	}
	return nil
}

func (s *Server) confirm(a session, password string) error {
	if _, ok := s.valid(a.ID, false); !ok {
		return errExpired
	}
	if s.demo && a.User == demoUser {
		return nil
	}
	key := "step:" + a.User
	if !s.auth.allow(key, 8) {
		return errSlow
	}
	if !s.auth.check(s.store.Snapshot().Users[a.User].Password, password) {
		return errAuth
	}
	s.auth.reset(key)
	if _, ok := s.valid(a.ID, false); !ok {
		return errExpired
	}
	return nil
}

func (s *Server) account(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	var in struct {
		Challenge   string `json:"challenge"`
		Device      string `json:"device"`
		Label       string `json:"label"`
		Root        string `json:"root"`
		Mode        string `json:"mode"`
		Days        int    `json:"days"`
		Action      string `json:"action"`
		Shared      bool   `json:"shared"`
		NewPassword string `json:"newPassword"`
		OTP         string `json:"otp"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	if s.demo && a.User == demoUser && in.Action != "dav" && in.Action != "revokeDAV" {
		return nil, errors.New("演示主账户不支持更改登录凭据，可创建测试账户体验")
	}
	if in.Action == "prepareMFA" {
		if current := s.store.Snapshot().Users[a.User]; current.MFA != "" || current.EmailOTP {
			return nil, errors.New("已设置动态口令")
		}
		a.PendingMFA = secure.NewSecret()
		a.PendingUntil = time.Now().Add(5 * time.Minute)
		s.auth.mu.Lock()
		current, ok := s.auth.active[a.ID]
		if !ok {
			s.auth.mu.Unlock()
			return nil, errExpired
		}
		current.PendingMFA = a.PendingMFA
		current.PendingUntil = a.PendingUntil
		s.auth.active[a.ID] = current
		s.auth.mu.Unlock()
		label := a.User + s.otpTag
		return map[string]any{"secret": a.PendingMFA, "label": label, "qr": otpqr.NAS(label, a.PendingMFA)}, nil
	}
	if in.Action == "enableMail" || in.Action == "disableMFA" || in.Action == "enableMFA" {
		s.systemMu.Lock()
		defer s.systemMu.Unlock()
		if err := s.alive(a); err != nil {
			return nil, err
		}
		if !s.auth.allow("mfa-change:"+a.User, 10) {
			return nil, errSlow
		}
	}
	result := map[string]any{}
	rotate := false
	var updated model.Account
	var nextPW secure.Password
	shared := false
	if in.Action == "password" {
		s.systemMu.Lock()
		defer s.systemMu.Unlock()
		if err := s.alive(a); err != nil {
			return nil, err
		}
		u := s.store.Snapshot().Users[a.User]
		shared = a.Admin && s.managed && (!u.SeparateSSH || in.Shared)
		if shared {
			if _, err := appliance.Credentials(in.NewPassword, ""); err != nil {
				return nil, err
			}
		}
		pw, e := secure.NewPassword(in.NewPassword)
		if e != nil {
			return nil, e
		}
		nextPW = pw
	}
	var validate []string
	if in.Action == "dav" {
		if in.Root == "" {
			in.Root = "/"
		}
		if !s.store.Snapshot().Can(a.User, in.Root, model.Browse) {
			return nil, os.ErrPermission
		}
		if in.Root != "/" {
			validate = []string{in.Root}
		}
	}
	update := s.store.Update
	if in.Action == "dav" || in.Action == "revokeDAV" {
		update = func(fn func(*model.State) error) error { return s.files.Policy(validate, true, fn) }
	}
	e := update(func(d *model.State) error {
		u := d.Users[a.User]
		if u.Revision != a.Revision || u.Disabled {
			return errExpired
		}
		switch in.Action {
		case "dav":
			if !d.Can(a.User, in.Root, model.Browse) {
				return os.ErrPermission
			}
			if in.Mode == "submit" && !d.Can(a.User, in.Root, model.Browse|model.Create) {
				return os.ErrPermission
			}
			token, err := u.IssueDAV(in.Label, in.Root, in.Mode, in.Days, time.Now())
			if err != nil {
				return err
			}
			result["token"] = token
		case "revokeDAV":
			if in.Device == "" {
				u.DAV = nil
			} else {
				index := slices.IndexFunc(u.DAV, func(t model.DAVToken) bool { return t.ID == in.Device })
				if index < 0 {
					return os.ErrNotExist
				}
				u.DAV = slices.Delete(u.DAV, index, index+1)
			}
		case "password":
			if shared {
				// Invalidate the old OS password before committing a new web
				// hash. A failed restart can be retried at the next login.
				if _, err := s.osCall(r.Context(), "suspend", a.User); err != nil {
					return err
				}
				u.SeparateSSH = false
				u.PendingSSH = true
			}
			u.Password = nextPW
			u.DAV = nil
			u.SFTP = nil
			rotate = true
		case "enableMail":
			if u.EmailOTP || u.MFA != "" || !s.checkMail(a, "enable", in.Challenge, in.OTP) {
				return errors.New("邮箱验证码不正确或已失效")
			}
			u.EmailOTP = true
			u.DAV = nil
			u.SFTP = nil
			codes, hashes := recoveryCodes()
			u.Recovery = hashes
			result["recovery"] = codes
			rotate = true
		case "enableMFA":
			s.auth.mu.Lock()
			current, present := s.auth.active[a.ID]
			s.auth.mu.Unlock()
			if !present || u.EmailOTP || u.MFA != "" || a.PendingMFA == "" || current.PendingMFA != a.PendingMFA || a.PendingUntil.Before(time.Now()) {
				return errExpired
			}
			step, ok := secure.VerifyCode(a.PendingMFA, in.OTP, 0, time.Now())
			if !ok {
				return errAuth
			}
			u.DAV = nil
			u.SFTP = nil
			u.MFA = a.PendingMFA
			u.LastStep = step
			codes, hashes := recoveryCodes()
			u.Recovery = hashes
			result["recovery"] = codes
			rotate = true
		case "disableMFA":
			_, ok := secure.VerifyCode(u.MFA, in.OTP, u.LastStep, time.Now())
			if u.EmailOTP {
				ok = s.checkMail(a, "disable", in.Challenge, in.OTP)
			}
			if !ok && !slices.Contains(u.Recovery, secure.Digest(in.OTP)) {
				return errAuth
			}
			u.DAV = nil
			u.SFTP = nil
			u.MFA = ""
			u.EmailOTP = false
			u.LastStep = 0
			u.Recovery = nil
			rotate = true
		case "signoutOthers":
			rotate = true
		default:
			return errors.New("未知账户操作")
		}
		if rotate {
			u.Revision++
			updated = u
		}
		d.Users[a.User] = u
		return nil
	})
	s.audit.record(a.User, ip(r), "账户安全", in.Action, e == nil)
	if e != nil {
		return nil, e
	}
	if rotate {
		s.pruneShares()
		s.logout(w, a)
		a = s.issue(w, r, a.User, updated)
	}
	if shared {
		if _, err := s.applyIdentity(a, "sync", in.NewPassword, "", true); err != nil {
			result["systemError"] = "网页密码已修改，旧 SSH 登录已停用。下次网页登录时将重试同步。"
		}
	}
	result["session"] = s.identity(r, a)
	return result, nil
}
