package web

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/notify"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Challenges are short lived, bound to a single action and session (or login
// scope) and never persisted. Verification stores the candidate only on success.
type mailBinding struct {
	User, Session, Purpose string
	Revision               uint64
}
type mailChallenge struct {
	Mail     notify.Mail
	ID, Hash string
	Until    time.Time
	Left     int
}
type challengeBook struct {
	mu     sync.Mutex
	active map[mailBinding]mailChallenge
}

func (b *challengeBook) sweep() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, c := range b.active {
		if time.Now().After(c.Until) {
			delete(b.active, key)
		}
	}
}
func (b *challengeBook) accept(key mailBinding, id, code string) (notify.Mail, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.active[key]
	if !ok || !secure.Same(c.ID, id) {
		return notify.Mail{}, false
	}
	if time.Now().After(c.Until) {
		delete(b.active, key)
		return notify.Mail{}, false
	}
	if !secure.Same(secure.Digest(id+code), c.Hash) {
		c.Left--
		if c.Left == 0 {
			delete(b.active, key)
		} else {
			b.active[key] = c
		}
		return notify.Mail{}, false
	}
	delete(b.active, key)
	return c.Mail, true
}
func (s *Server) challenge(ctx context.Context, binding mailBinding, m notify.Mail, subject string) (string, error) {
	u, ok := s.store.Snapshot().Users[binding.User]
	if !ok || u.Disabled || u.Revision != binding.Revision {
		return "", errExpired
	}
	if err := m.Validate(u.Role == "admin"); err != nil {
		return "", err
	}
	if !s.auth.allow("mail-code:"+binding.User+":"+binding.Purpose, 5) || !s.auth.allow("mail-target:"+secure.Digest(m.Email), 10) || !s.auth.allow("mail-global", 120) {
		return "", errSlow
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	code := fmt.Sprintf("%06d", n.Int64())
	id := secure.Random(20)
	if err := s.inbox.SendCode(ctx, m, code, subject); err != nil {
		return "", err
	}
	c := mailChallenge{ID: id, Mail: m, Hash: secure.Digest(id + code), Until: time.Now().Add(10 * time.Minute), Left: 5}
	s.codes.mu.Lock()
	defer s.codes.mu.Unlock()
	if s.codes.active == nil {
		s.codes.active = make(map[mailBinding]mailChallenge)
	}
	s.codes.active[binding] = c
	return id, nil
}
func (a session) binding(purpose string) mailBinding {
	return mailBinding{a.User, a.ID, purpose, a.Revision}
}
func (s *Server) sendSettingsCode(ctx context.Context, a session, purpose string, m notify.Mail) (any, error) {
	u := s.store.Snapshot().Users[a.User]
	title := "验证邮箱"
	switch purpose {
	case "verify":
		if u.EmailOTP {
			return nil, errors.New("请先关闭邮箱二步验证，再更换邮箱或发信服务器")
		}
		// Do not reuse a password if any SMTP destination or identity changes.
		old := s.inbox.Profile(a.User).Mail
		if m.Secret == "" && m.Host == old.Host && m.Port == old.Port && m.Mode == old.Mode && m.User == old.User && m.From == old.From && m.LAN == old.LAN {
			m.Secret = old.Secret
		}
	case "enable", "disable", "relay":
		if purpose == "enable" && (u.EmailOTP || u.MFA != "") || purpose != "enable" && !u.EmailOTP || purpose == "relay" && !a.Admin {
			return nil, os.ErrPermission
		}
		m = s.inbox.Profile(a.User).Mail
		title = map[string]string{"enable": "启用邮箱二步验证", "disable": "停用邮箱二步验证", "relay": "修改中继设置"}[purpose]
	default:
		return nil, os.ErrPermission
	}
	id, err := s.challenge(ctx, a.binding(purpose), m, title)
	if err != nil {
		return nil, err
	}
	return map[string]string{"challenge": id}, nil
}

func (s *Server) verifyMail(a session, id, code string) error {
	s.systemMu.Lock()
	defer s.systemMu.Unlock()
	if err := s.alive(a); err != nil {
		return err
	}
	if s.store.Snapshot().Users[a.User].EmailOTP {
		return os.ErrPermission
	}
	m, ok := s.codes.accept(a.binding("verify"), id, code)
	if !ok {
		return errors.New("验证码不正确或已失效，请重新核对")
	}
	err := s.inbox.Update(a.User, func(p *notify.Profile) error { p.Mail = m; return nil })
	if err == nil {
		s.codes.mu.Lock()
		for k := range s.codes.active {
			if k.User == a.User {
				delete(s.codes.active, k)
			}
		}
		s.codes.mu.Unlock()
	}
	return err
}
func (s *Server) checkMail(a session, purpose, id, code string) bool {
	mail, ok := s.codes.accept(a.binding(purpose), id, code)
	return ok && mail == s.inbox.Profile(a.User).Mail
}

func recoveryCodes() ([]string, []string) {
	codes := make([]string, 8)
	hashes := make([]string, len(codes))
	for i := range codes {
		codes[i] = secure.Random(10)
		hashes[i] = secure.Digest(codes[i])
	}
	return codes, hashes
}
