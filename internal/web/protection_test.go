package web

import (
	"github.com/AliceSync/zslm-nas/internal/loginguard"
	"testing"
)

func TestProtectionWorkflow(t *testing.T) {
	s, ts, owner := fixture(t, true)
	other := makeBrowser(t, ts)
	other.call(401, "GET", "/api/login-protection", nil)
	p := loginguard.Default()
	p.Failures = 2
	p.Kinds = []string{"click"}
	p.Captcha = true
	save := func(code int, rev uint64) {
		owner.call(code, "POST", "/api/login-protection", map[string]any{"action": "configure", "policy": p, "revision": rev})
	}
	p.Deny = []string{"127.0.0.1"}
	save(400, 1)
	p.Deny = []string{"192.0.2.0/24"}
	save(200, 1)
	if parse(t, other.call(200, "GET", "/api/session", nil))["captcha"] != true {
		t.Fatal("no challenge")
	}
	if parse(t, other.call(200, "GET", "/api/login-challenge", nil))["kind"] != "click" {
		t.Fatal("wrong challenge")
	}
	login := credential{User: "tester", Password: testPW}
	other.call(400, "POST", "/api/login", login)
	other.call(429, "POST", "/api/login", login, "X-Forwarded-For", "192.0.2.13")
	other.call(429, "GET", "/api/login-challenge", nil)
	// An existing session remains useful to undo the rule.
	if len(s.guard.State("127.0.0.1").Blocks) != 1 {
		t.Fatal("expected source ban")
	}
	owner.call(200, "POST", "/api/login-protection", map[string]string{"action": "unblock", "source": "127.0.0.1"})
	p.Captcha = false
	save(200, 2)
	other.call(200, "POST", "/api/login", login)
}
