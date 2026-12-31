package web

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/notify"
)

type mailSink struct {
	mu   sync.Mutex
	sent []string
	fail bool
}

func (m *mailSink) Deliver(ctx context.Context, mail notify.Mail, ch notify.Channel, title, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return notify.ErrMail
	}
	if ch.Kind == "mail" && strings.Contains(body, "验证码") {
		m.sent = append(m.sent, regexp.MustCompile(`[0-9]{6}`).FindString(body))
	}
	return nil
}
func (m *mailSink) latest(t *testing.T) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sent) == 0 || m.sent[len(m.sent)-1] == "" {
		t.Fatal("verification email missing")
	}
	return m.sent[len(m.sent)-1]
}

func TestVerifiedMailboxAndSecondStep(t *testing.T) {
	sink := &mailSink{fail: true}
	s, ts, b := fixtureNotify(t, true, sink)
	mailbox := notify.Mail{Host: "smtp.example.org", Mode: "starttls", Port: 587, Email: "rin@example.org", From: "from@example.org", User: "from", Secret: "mail-test-password"}
	const url = "/api/notifications"
	request := func(p string) string {
		return parse(t, b.call(200, "POST", url, map[string]any{"action": "code", "purpose": p, "mail": mailbox}))["challenge"].(string)
	}
	b.call(400, "POST", url, map[string]any{"action": "code", "purpose": "verify", "mail": mailbox})
	sink.fail = false
	id := request("verify")
	code := sink.latest(t)
	body := map[string]any{"action": "verify", "challenge": id, "code": "incorrect"}
	b.call(400, "POST", url, body)
	if s.inbox.Profile("tester").Mail.Email != "" {
		t.Fatal("stored unverified address")
	}
	body["code"] = code
	other := makeBrowser(t, ts)
	login := credential{User: "tester", Password: testPW}
	other.csrf = parse(t, other.call(200, "POST", "/api/login", login))["csrf"].(string)
	other.call(400, "POST", url, body)
	b.call(200, "POST", url, body)
	b.call(400, "POST", url, body)
	if got := s.inbox.Profile("tester").Mail; got != mailbox {
		t.Fatal("unexpected mailbox")
	}
	b.call(200, "POST", url, map[string]any{"action": "save", "channel": notify.Channel{Kind: "bark", Label: "phone", URL: "https://api.day.app", Enabled: true, Token: "secret-bark-key", Events: []string{"download"}}})
	for _, p := range []string{url, "/api/session", "/api/events", "/api/policy"} {
		data := string(b.call(200, "GET", p, nil))
		for _, secret := range []string{mailbox.Secret, "secret-bark-key", code} {
			if strings.Contains(data, secret) {
				t.Fatal("sensitive value in " + p)
			}
		}
	}
	id = request("enable")
	b.call(400, "POST", "/api/account", map[string]string{"action": "enableMail", "challenge": id, "otp": "not-code"})
	out := parse(t, b.call(200, "POST", "/api/account", map[string]string{"action": "enableMail", "challenge": id, "otp": sink.latest(t)}))
	recovery := out["recovery"].([]any)[0].(string)
	b.csrf = out["session"].(map[string]any)["csrf"].(string)
	b.call(400, "POST", url, map[string]any{"action": "remove-mail"})
	b.call(400, "POST", url, map[string]any{"action": "code", "purpose": "verify", "mail": mailbox})
	other.call(401, "GET", "/api/overview", nil)
	challenge := parse(t, other.call(200, "POST", "/api/login", login))
	if challenge["emailOTP"] != true || challenge["sent"] != true || challenge["needOTP"] != true {
		t.Fatal(challenge)
	}
	other.call(401, "GET", "/api/overview", nil)
	login.Challenge = challenge["challenge"].(string)
	login.OTP = sink.latest(t)
	other.csrf = parse(t, other.call(200, "POST", "/api/login", login))["csrf"].(string)
	makeBrowser(t, ts).call(401, "POST", "/api/login", login)
	login.OTP = recovery
	makeBrowser(t, ts).call(200, "POST", "/api/login", login)
	makeBrowser(t, ts).call(401, "POST", "/api/login", login)
	id = request("disable")
	out = parse(t, b.call(200, "POST", "/api/account", map[string]string{"action": "disableMFA", "challenge": id, "otp": sink.latest(t)}))
	if out["session"].(map[string]any)["mfa"] != false {
		t.Fatal("email MFA did not turn off")
	}
}

func TestEmailBoundsAndPurpose(t *testing.T) {
	sink := &mailSink{}
	s, _, b := fixtureNotify(t, true, sink)
	mailbox := notify.Mail{Host: "smtp.example.org", Mode: "tls", Port: 465, Email: "rin@example.org", From: "from@example.org"}
	k := mailBinding{"tester", "session", "verify", s.store.Snapshot().Users["tester"].Revision}
	id, err := s.challenge(t.Context(), k, mailbox, "验证邮箱")
	if err != nil {
		t.Fatal(err)
	}
	code := sink.latest(t)
	for _, other := range []mailBinding{{"tester", "session", "login", k.Revision}, {"other", "session", "verify", k.Revision}, {"tester", "session", "verify", k.Revision + 1}} {
		if _, ok := s.codes.accept(other, id, code); ok {
			t.Fatal("cross-use")
		}
	}
	for range 5 {
		s.codes.accept(k, id, "wrong")
	}
	if _, ok := s.codes.accept(k, id, code); ok {
		t.Fatal("guess budget ignored")
	}
	id, _ = s.challenge(t.Context(), k, mailbox, "验证邮箱")
	s.codes.mu.Lock()
	v := s.codes.active[k]
	v.Until = time.Now().Add(-time.Minute)
	s.codes.active[k] = v
	s.codes.mu.Unlock()
	if _, ok := s.codes.accept(k, id, sink.latest(t)); ok {
		t.Fatal("expired code")
	}
	b.call(400, "POST", "/api/notifications", map[string]any{"action": "save", "channel": notify.Channel{Kind: "mail", Label: "test", Events: []string{"app"}}})
}
func TestAvatarReencodedAndPrivate(t *testing.T) {
	s, ts, b := fixture(t, true)
	b.call(400, "PUT", "/api/avatar", "<svg><script>alert(1)</script></svg>")
	b.call(400, "PUT", "/api/avatar", strings.Repeat("x", 2<<20+1))
	var data bytes.Buffer
	png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 240, 120)))
	b.call(200, "PUT", "/api/avatar", data.String()+"private-metadata")
	got := b.call(200, "GET", "/api/avatar", nil)
	cfg, err := png.DecodeConfig(bytes.NewReader(got))
	if err != nil || cfg.Width != 192 || cfg.Height != 192 || bytes.Contains(got, []byte("metadata")) {
		t.Fatal("not re-encoded")
	}
	b.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "other", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	member := makeBrowser(t, ts)
	member.csrf = parse(t, member.call(200, "POST", "/api/login", credential{User: "other", Password: testPW}))["csrf"].(string)
	member.call(404, "GET", "/api/avatar?user=tester", nil)
	member.call(400, "POST", "/api/notifications", map[string]any{"action": "save", "channel": notify.Channel{Kind: "ntfy", Topic: "secret", URL: "https://example.org", Label: "x", Events: []string{"storage"}}})
	b.call(200, "DELETE", "/api/avatar", nil)
	b.call(404, "GET", "/api/avatar", nil)
}

func TestNotificationRoutesAndRedaction(t *testing.T) {
	s, _, _ := fixture(t, true)
	for _, tc := range []struct {
		action, category, app, title string
		admin                        bool
	}{
		{"系统 · package-apply", "update", "system", "维护任务", true},
		{"系统 · 作死Nas 版本检查", "update", "system", "版本检查", true},
		{"主机 · smart-scan", "storage", "storage", "扫描磁盘", true},
		{"主机 · vm", "service", "vm", "虚拟机", true},
		{"主机 · vm-network", "network", "vm", "虚拟网络", true},
		{"远程访问 · connect", "network", "system", "远程访问", true},
		{"文件 · trash", "file", "trash", "回收站", false},
		{"文件 · restore", "file", "files", "还原", false},
		{"存储工具扫描 · dedup", "app", "plugins", "重复文件检查已完成", false},
		{"存储工具扫描 · verify", "app", "plugins", "完整性校验已完成", false},
		{"AutoTask · 安装", "service", "system", "AutoTask", true},
		{"AutoTask · 启动", "service", "system", "AutoTask", true},
		{"AutoTask · 停止", "service", "system", "AutoTask", true},
		{"AutoTask · 卸载", "service", "system", "AutoTask", true},
		{"上传文件", "file", "files", "上传完成", false},
		{"下载 · complete", "download", "downloads", "下载完成", false},
	} {
		s.event(Event{Action: tc.action, User: "tester", Source: "private-address", Target: "private-path", OK: true})
		rows, _ := s.inbox.Inbox("tester", true, 1)
		if len(rows) != 1 {
			t.Fatal(tc.action)
		}
		r := rows[0]
		if r.Category != tc.category || r.App != tc.app || !strings.Contains(r.Title, tc.title) || (r.User == "") != tc.admin || strings.Contains(r.Title+r.Detail, "private-") {
			t.Fatal(tc.action, r)
		}
		if tc.app == "plugins" && !strings.HasSuffix(tc.action, " · "+r.Tab) || strings.HasPrefix(tc.action, "AutoTask") && r.Tab != "addons" {
			t.Fatal("notification destination", tc, r)
		}
		if tc.action == "系统 · package-apply" && !strings.Contains(r.Detail, "已提交") {
			t.Fatal("queued work must not be reported as finished")
		}
	}
	previous, _ := s.inbox.Inbox("tester", true, 1)
	for _, action := range []string{"文件 · private-input", "AutoTask · 面板操作", "存储工具扫描 · private-input"} {
		s.event(Event{Action: action, User: "tester", Target: "private-secret", OK: true})
	}
	current, _ := s.inbox.Inbox("tester", true, 1)
	if len(current) != 1 || current[0].ID != previous[0].ID {
		t.Fatal("unexpected notification", current)
	}
	rows, _ := s.inbox.Inbox("tester", false, 20)
	for _, r := range rows {
		if r.User != "tester" || strings.Contains(r.Title+r.Detail, "private-") {
			t.Fatal(r)
		}
	}
}
