package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Use the temporarily enrolled secret exactly as an authenticator would.
func authenticator(t *testing.T, secret string) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	h := hmac.New(sha1.New, key)
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()/30)))
	code := h.Sum(nil)
	offset := code[len(code)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(code[offset:])&0x7fffffff)%1000000)
}

func TestEnrollmentRecoveryAndRevocation(t *testing.T) {
	s, ts, b := fixture(t, true)
	other := makeBrowser(t, ts)
	login := credential{User: "tester", Password: testPW}
	other.call(200, "POST", "/api/login", login)
	account := func(name, otp string) map[string]any {
		return parse(t, b.call(200, "POST", "/api/account", map[string]string{"action": name, "otp": otp}))
	}
	setup := account("prepareMFA", "")
	secret, symbol := setup["secret"].(string), setup["qr"].(string)
	if setup["label"] != "tester" || !strings.HasPrefix(symbol, "M4 4h7v1h-7z") || strings.Contains(symbol, secret) {
		t.Fatal("missing QR or cleartext in path")
	}
	login.OTP = authenticator(t, secret)
	enrolled := account("enableMFA", login.OTP)
	codes := enrolled["recovery"].([]any)
	if len(codes) != 8 || enrolled["secret"] != nil || enrolled["qr"] != nil {
		t.Fatal("missing one-time recovery codes")
	}
	b.csrf = enrolled["session"].(map[string]any)["csrf"].(string)
	other.call(401, "GET", "/api/overview", nil)
	other.call(401, "POST", "/api/login", login) // already used during enrollment
	login.OTP = ""
	if parse(t, other.call(200, "POST", "/api/login", login))["needOTP"] != true {
		t.Fatal("OTP not required")
	}
	other.call(401, "GET", "/api/overview", nil)
	login.OTP = codes[0].(string)
	other.call(200, "POST", "/api/login", login)
	makeBrowser(t, ts).call(401, "POST", "/api/login", login)
	if len(s.store.Snapshot().Users["tester"].Recovery) != 7 {
		t.Fatal("recovery code not consumed")
	}
	tok, id := addDAV(t, b, "photo", "/local/user/tester", "read")
	b.davLogin = "zs_photo"
	b.dav = tok
	b.call(207, "PROPFIND", "/dav/photo/", nil, "Depth", "0")
	changed := parse(t, b.call(200, "POST", "/api/account", map[string]string{"action": "password", "newPassword": testPW + " updated"}))
	b.csrf = changed["session"].(map[string]any)["csrf"].(string)
	b.call(207, "PROPFIND", "/dav/photo/", nil, "Depth", "0") // independent credentials
	editDAV(t, b, "delete", id)
	b.call(401, "PROPFIND", "/dav/photo/", nil, "Depth", "0")
	other.call(401, "GET", "/api/overview", nil)
	b.call(200, "GET", "/api/ping", nil)
	events := string(b.call(200, "GET", "/api/events", nil))
	for _, v := range []string{tok, secret, symbol, testPW, login.OTP} {
		if strings.Contains(events, v) {
			t.Fatal("secret in audit data")
		}
	}
}

func TestAuditSurvivesDamagedAndOversizeLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	if e := os.WriteFile(p, []byte(strings.Repeat("{", 140000)+"\ninvalid\n"), 0600); e != nil {
		t.Fatal(e)
	}
	log := audit{file: p}
	log.record("test", "local", "read\n\u202e", strings.Repeat("<", 1<<16), false)
	log.record("admin", "local", "ready", "local", true)
	next := audit{file: p}
	if e := next.load(); e != nil {
		t.Fatal(e)
	}
	out := next.list("admin", true, 10)
	if len(out) != 2 || out[0].Action != "ready" || len(out[1].Target) > 4500 || strings.ContainsAny(out[1].Action, "\n\u202e") {
		t.Fatalf("unexpected audit results %d", len(out))
	}
	if len(next.list("test", false, 10)) != 1 {
		t.Fatal("non-admin event visibility")
	}
}

func TestTransferDeadlineAndRevocation(t *testing.T) {
	calls := 0
	active := true
	f := flow{ctx: context.Background(), deadline: func(next time.Time) error {
		if next.Before(time.Now().Add(time.Minute)) {
			t.Error("deadline too short")
		}
		calls++
		return nil
	}, authorize: func() bool { return active }, stop: time.Now().Add(time.Hour)}
	if f.allow() != nil || f.allow() != nil || calls != 1 {
		t.Fatal(calls)
	}
	active = false
	f.check = time.Now().Add(-time.Second)
	if !errors.Is(f.allow(), os.ErrPermission) {
		t.Fatal("continued after revocation")
	}
	active = true
	f.stop = time.Now().Add(-time.Second)
	if !errors.Is(f.allow(), os.ErrPermission) {
		t.Fatal("continued after expiry")
	}
}

func TestSingleAdminPassword(t *testing.T) {
	s, ts, b := fixture(t, false)
	s.managed = true
	setup := credential{User: "tester", Password: "12345678"}
	body := parse(t, b.call(200, "POST", "/api/setup", setup))
	b.csrf = body["csrf"].(string)
	if body["systemError"] != nil || body["separateSSH"] != false || body["pendingSSH"] != false {
		t.Fatal(body)
	}
	isActive := func() bool {
		return parse(t, b.call(200, "GET", "/api/system?view=identity", nil))["activated"] == true
	}
	if !isActive() {
		t.Fatal("administrator not mapped")
	}
	change := func(pass string, shared bool) {
		msg := parse(t, b.call(200, "POST", "/api/account", map[string]any{"action": "password", "newPassword": pass, "shared": shared}))
		if msg["systemError"] != nil {
			t.Fatal(msg)
		}
		b.csrf = msg["session"].(map[string]any)["csrf"].(string)
		if !isActive() {
			t.Fatal("administrator login revoked")
		}
	}
	change("changeme", false)
	b.call(200, "POST", "/api/system", map[string]any{"action": "activate", "systemPassword": "independent"})
	if !s.store.Snapshot().Users["tester"].SeparateSSH {
		t.Fatal("separate password not selected")
	}
	change("new-password", false)
	if !s.store.Snapshot().Users["tester"].SeparateSSH {
		t.Fatal("independent password lost")
	}
	change("one-password", true)
	if s.store.Snapshot().Users["tester"].SeparateSSH {
		t.Fatal("shared password not restored")
	}
	b.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "another", "role": "admin", "newPassword": "12345678", "revision": s.store.Snapshot().Revision})
	other := makeBrowser(t, ts)
	msg := parse(t, other.call(200, "POST", "/api/login", credential{User: "another", Password: "12345678"}))
	other.csrf = msg["csrf"].(string)
	if msg["systemError"] != nil || msg["pendingSSH"] != false {
		t.Fatal("second admin not enrolled", msg)
	}
	if parse(t, other.call(200, "GET", "/api/system?view=identity", nil))["activated"] != true {
		t.Fatal("SSH pending")
	}
	for _, bad := range []map[string]any{
		{"role": "invalid"},
		{"role": "member", "groups": []string{"missing"}},
	} {
		bad["action"], bad["name"], bad["revision"] = "updateUser", "another", s.store.Snapshot().Revision
		b.call(400, "POST", "/api/policy", bad)
		if state, err := s.osCall(t.Context(), "whoami", "another"); err != nil || !state.Activated {
			t.Fatal("invalid policy disabled SSH", err)
		}
		other.call(200, "GET", "/api/overview", nil)
	}
	b.call(200, "POST", "/api/policy", map[string]any{"action": "updateUser", "name": "another", "role": "member", "revision": s.store.Snapshot().Revision})
	other.call(401, "GET", "/api/system", nil)
	if state, err := s.osCall(t.Context(), "whoami", "another"); err != nil || state.Activated {
		t.Fatal("demoted user retains SSH", err)
	}
}
