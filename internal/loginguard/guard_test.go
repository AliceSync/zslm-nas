package loginguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBanWindowReopenAndRules(t *testing.T) {
	dir := t.TempDir()
	g := Open(dir)
	now := time.Now()
	g.now = func() time.Time { return now }
	self := "192.0.2.5"
	other := "2001:db8::6"
	p := Default()
	p.Failures = 2
	p.Window = 3
	p.Duration = 6
	p.Allow = []string{"192.0.2.0/25", "192.0.2.0/25"}
	p.Deny = []string{"192.0.2.11", "2001:db8:113::/48"}
	st, e := g.Configure(self, p, 1)
	if e != nil || len(st.Policy.Allow) != 1 || st.Revision != 2 {
		t.Fatal(st, e)
	}
	if g.Check(self, true) != nil || g.Check("::ffff:192.0.2.11", false) != ErrDenied || g.Check("relay/2001:db8:113::2", true) != ErrDenied {
		t.Fatal("priority of address rules")
	}
	if g.Failure(self) || g.Failure(self) {
		t.Fatal("automatic ban applied to allowlist")
	}
	if g.Failure(other) {
		t.Fatal()
	}
	now = now.Add(4 * time.Minute)
	if g.Failure(other) {
		t.Fatal("expired attempt")
	}
	g.Success(other)
	if g.Failure(other) || !g.Failure(other) || g.Check(other, true) != ErrBlocked || g.Check(other, false) != nil {
		t.Fatal("counter reset and ban")
	}
	if g.Check("relay/"+other, true) != nil {
		t.Fatal("mixed relay and local counters")
	}
	if now = now.Add(7 * time.Minute); g.Check(other, true) != nil {
		t.Fatal("stale ban")
	}
	g = Open(dir)
	if g.Check(other, true) != ErrBlocked {
		t.Fatal("ban lost on restart")
	}
	if _, e = g.Unblock(self, other); e != nil || Open(dir).Check(other, true) != nil {
		t.Fatal("did not persist unblock")
	}
	if _, e = g.Configure(self, p, 1); e == nil {
		t.Fatal("stale update")
	}
	p.AllowOnly = true
	if _, e = g.Configure(self, p, 2); e != nil || g.Check(other, true) != ErrDenied {
		t.Fatal("allow only")
	}
	p.Deny = []string{"192.0.2.0/24"}
	if _, e = g.Configure(self, p, 3); e == nil || g.Check(self, true) != nil {
		t.Fatal("self lockout")
	}
}
func TestInvalidConfig(t *testing.T) {
	for _, v := range []string{"127.0.0.1/24", "::/0", "::ffff:127.0.0.1/105", "10.*.1.5", "test", "fe80::1%eth0", "192.0.2.3:9443"} {
		p := Default()
		p.Allow = []string{v}
		if _, err := compile(p); err == nil {
			t.Errorf("bad address %q", v)
		}
	}
	for _, k := range [][]string{nil, {"none"}, {"slider", "slider"}} {
		p := Default()
		p.Captcha = true
		p.Kinds = k
		if _, err := compile(p); err == nil {
			t.Fatal(k)
		}
	}
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, "login-guard.json"), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if Open(d).Check("127.0.0.1", true) != ErrPolicy {
		t.Fatal("discarded unreadable ACL")
	}
}
func TestQuestionsAreOneUseAndScoped(t *testing.T) {
	g := Open(t.TempDir())
	now := time.Now()
	g.now = func() time.Time { return now }
	src, scope := "192.0.2.7", "connection-a"
	p := Default()
	p.Captcha = true
	for _, kind := range Default().Kinds {
		p.Kinds = []string{kind}
		if _, err := g.Configure(src, p, g.revision); err != nil {
			t.Fatal(err)
		}
		newQuestion := func() Answer {
			q, e := g.NewChallenge(src, scope)
			if e != nil || q.Kind != kind || len(q.ID) != 40 {
				t.Fatal(kind, e)
			}
			b, _ := json.Marshal(q)
			if bytes.Contains(b, []byte("answer")) || bytes.Contains(b, []byte("\"x\":")) {
				t.Fatal("leaked verifier")
			}
			i, e := png.Decode(bytes.NewReader(q.Image))
			if e != nil || i.Bounds().Dx() != Width || i.Bounds().Dy() != Height {
				t.Fatal("not a complete image")
			}
			key := g.pending[q.ID]
			return Answer{ID: q.ID, Text: key.answer, X: key.x, Y: key.y}
		}
		verify := func(a Answer) error { return g.Verify(src, scope, "alice", 1, false, a) }
		a := newQuestion()
		if g.Verify("192.0.2.8", scope, "alice", 1, false, a) != ErrCaptcha || g.Verify(src, "other", "alice", 1, false, a) != ErrCaptcha {
			t.Fatal("binding")
		}
		if verify(a) != nil || verify(a) != ErrCaptcha {
			t.Fatal("reuse", kind)
		}
		a = newQuestion()
		if verify(Answer{ID: a.ID, X: -1, Y: -1, Text: "wrong"}) != ErrCaptcha || verify(a) != ErrCaptcha {
			t.Fatal("repeat guess")
		}
		a = newQuestion()
		now = now.Add(2 * time.Minute)
		if !errors.Is(verify(a), ErrCaptcha) {
			t.Fatal("expiry")
		}
		a = newQuestion()
		var success atomic.Int32
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if verify(a) == nil {
					success.Add(1)
				}
			})
		}
		wg.Wait()
		if success.Load() != 1 {
			t.Fatal("concurrent replay")
		}
	}
	for _, c := range []struct {
		user       string
		rev        uint64
		otp, allow bool
	}{{"alice", 1, false, false}, {"alice", 1, true, true}, {"alice", 2, true, false}, {"other", 1, true, false}} {
		id, e := g.Continue(src, scope, "alice", 1)
		if e != nil {
			t.Fatal(e)
		}
		match := g.Verify(src, scope, c.user, c.rev, c.otp, Answer{ID: id}) == nil
		if match != c.allow {
			t.Fatal("invalid continuation")
		}
	}
	g.pending[strings.Repeat("0", 40)] = question{kind: "slider", binding: src + "|" + scope, x: 150, until: now.Add(time.Minute)}
	if g.Verify(src, scope, "a", 1, false, Answer{ID: strings.Repeat("0", 40), X: 154}) != nil {
		t.Fatal("slider tolerance")
	}
}
