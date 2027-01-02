package notify

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

type capture struct {
	calls []string
	fail  bool
}

func (m *capture) Deliver(ctx context.Context, mail Mail, ch Channel, title, body string) error {
	m.calls = append(m.calls, ch.Kind)
	if m.fail {
		return ErrDelivery
	}
	return nil
}
func TestJournalAndScope(t *testing.T) {
	dir := t.TempDir()
	cap := &capture{fail: true}
	users := func() map[string]bool { return map[string]bool{"admin": true, "reader": false} }
	c, err := Open(dir, users, cap)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Update("admin", func(p *Profile) error {
		p.Mail = Mail{Host: "smtp.example.org", Port: 587, Mode: "starttls", User: "me", Secret: "test-password", From: "me@example.org", Email: "me@example.org"}
		for _, kind := range []string{"mail", "ntfy", "bark", "gotify"} {
			ch := Channel{Kind: kind, Label: kind, Enabled: true, Events: []string{"storage", "app"}}
			if kind != "mail" {
				ch.Token = "secret-marker"
				ch.URL = "https://push.example.org"
			}
			if kind == "ntfy" {
				ch.Topic = "secret-topic"
			}
			if e := p.Set(ch, true); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(c.key)
	pub, _ := json.Marshal(c.Profile("admin").Public())
	for _, secret := range []string{"test-password", "secret-marker", "secret-topic"} {
		if strings.Contains(string(raw)+string(pub), secret) {
			t.Fatal("secret exposed")
		}
	}
	row := Event{Title: "阵列降级", Detail: "检查备份", Category: "storage", Level: "red"}
	c.Alerts([]Event{row})
	c.Alerts([]Event{row})
	if _, n := c.Inbox("reader", false, 50); n != 0 {
		t.Fatal("scope")
	}
	if n := len(c.book.Jobs); n != 4 {
		t.Fatal(n)
	}
	ev, n := c.Inbox("admin", true, 50)
	if n != 1 || c.Read("reader", false, ev[0].ID) == nil || c.Read("admin", true, ev[0].ID) != nil {
		t.Fatal("ack")
	}
	if !c.process(t.Context()) || len(c.book.Jobs) != 4 {
		t.Fatal("missing retry")
	}
	c, err = Open(dir, users, cap)
	if err != nil {
		t.Fatal(err)
	}
	c.Alerts([]Event{row})
	if _, n := c.Inbox("admin", true, 50); n != 0 {
		t.Fatal("lost alert dedup")
	}
	if len(c.book.Jobs) != 4 || c.book.Jobs[0].Attempt != 1 {
		t.Fatal("lost persistent retry")
	}
	c.book.Jobs[0].Next = time.Time{}
	cap.fail = false
	for c.process(t.Context()) {
	}
	if len(cap.calls) != 5 || len(c.Deliveries("admin")) != 4 {
		t.Fatal(cap.calls)
	}
	c.Publish(Event{User: "reader", Title: "完成", Detail: "app", Category: "app"})
	if len(c.book.Jobs) != 0 {
		t.Fatal("private user event sent to admin")
	}
	p := c.Profile("admin")
	v := p.Public().Channels[2]
	v.URL = "https://different.example.org"
	if p.Set(v, true) == nil {
		t.Fatal("replayed saved token to changed destination")
	}
	raw[0] ^= 1
	if os.WriteFile(c.key, raw, 0600) != nil {
		t.Fatal("write")
	}
	if _, err = Open(dir, users, cap); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestDemotedOwnerCanRemoveRestrictedChannels(t *testing.T) {
	admin := true
	sender := &capture{}
	c, err := Open(t.TempDir(), func() map[string]bool { return map[string]bool{"owner": admin} }, sender)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Update("owner", func(p *Profile) error {
		p.Mail = Mail{Host: "mail.example.org", Port: 465, Mode: "tls", LAN: true, From: "nas@example.org", Email: "owner@example.org"}
		for _, ch := range []Channel{
			{Kind: "mail", Label: "LAN", Enabled: true, Events: []string{"app"}},
			{Kind: "bark", Label: "Storage", URL: "https://notify.example.org", Token: "marker", Enabled: true, Events: []string{"storage", "app"}},
			{Kind: "ntfy", Label: "LAN", URL: "https://notify.example.org", Topic: "private", Enabled: true, Events: []string{"app"}, LAN: true},
		} {
			if err := p.Set(ch, true); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	admin = false
	p := c.Profile("owner")
	if count := len(p.Restricted(false)); count != 4 {
		t.Fatalf("wrong restricted count %d", count)
	}
	for _, ch := range p.Channels {
		if c.Test(t.Context(), "owner", ch.ID) == nil {
			t.Fatal("restricted test allowed")
		}
	}
	c.Publish(Event{User: "owner", Title: "done", Detail: "ok", Category: "app"})
	if c.process(t.Context()) || len(sender.calls) > 0 {
		t.Fatal("restricted delivery")
	}
	if err = c.Update("owner", func(p *Profile) error { p.Channels[1].Token = "changed"; return nil }); err == nil {
		t.Fatal("restricted edit")
	}
	if err = c.Update("owner", func(p *Profile) error { p.Mail.Host = "other.example.org"; return nil }); err == nil {
		t.Fatal("restricted mail")
	}
	if err = c.Update("owner", func(p *Profile) error {
		return p.Set(Channel{Kind: "bark", Label: "New", URL: "https://push.example.org", Token: "token", Events: []string{"app"}}, false)
	}); err != nil {
		t.Fatal(err)
	}
	if err = c.Update("owner", func(p *Profile) error { p.Channels = p.Channels[1:]; p.Mail = Mail{}; return nil }); err != nil {
		t.Fatal(err)
	}
	if err = c.Update("owner", func(p *Profile) error { p.Channels = p.Channels[1:]; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(c.Profile("owner").Restricted(false)) != 1 {
		t.Fatal("did not remove the restricted channels")
	}
}

type sending struct {
	started chan struct{}
	finish  chan struct{}
}

func (s *sending) Deliver(context.Context, Mail, Channel, string, string) error {
	close(s.started)
	<-s.finish
	return ErrDelivery
}

func TestIndependentCompletions(t *testing.T) {
	c, err := Open(t.TempDir(), func() map[string]bool { return map[string]bool{"owner": true} }, &capture{})
	if err != nil {
		t.Fatal(err)
	}
	for _, cat := range []string{"download", "app", "security"} {
		for range 2 {
			c.Publish(Event{User: "owner", Category: cat, Title: "same", Detail: "same"})
		}
	}
	newest, unread := c.Inbox("owner", true, 2)
	if len(newest) != 2 || unread != 5 {
		t.Fatal(newest, unread)
	}
	if err := c.Read("owner", true, newest[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, unread = c.Inbox("owner", true, 1); unread != 0 {
		t.Fatal("mark all did not include hidden records")
	}
}

func TestRetrySurvivesIndependentChannelEdit(t *testing.T) {
	sender := &sending{make(chan struct{}), make(chan struct{})}
	dir := t.TempDir()
	users := func() map[string]bool { return map[string]bool{"owner": true} }
	c, err := Open(dir, users, sender)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Update("owner", func(p *Profile) error {
		for _, token := range []string{"first", "second"} {
			if err := p.Set(Channel{Kind: "bark", Label: token, URL: "https://example.org", Token: token, Events: []string{"download"}, Enabled: true}, true); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.Publish(Event{User: "owner", Category: "download", Title: "ok", Detail: "download"})
	if n := len(c.book.Jobs); n != 2 {
		t.Fatal(n)
	}
	done := make(chan bool, 1)
	go func() { done <- c.process(t.Context()) }()
	<-sender.started
	err = c.Update("owner", func(p *Profile) error { p.Channels[1].Token = "replace"; return nil })
	close(sender.finish)
	if !<-done || err != nil {
		t.Fatal(err)
	}
	cap := &capture{}
	c, err = Open(dir, users, cap)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.book.Jobs) != 1 || c.book.Jobs[0].Channel != c.Profile("owner").Channels[0].ID || c.book.Jobs[0].Attempt != 1 {
		t.Fatal(c.book.Jobs)
	}
	c.book.Jobs[0].Next = time.Time{}
	if !c.process(t.Context()) || len(cap.calls) != 1 || len(c.book.Jobs) != 0 {
		t.Fatal(cap.calls)
	}
}

func TestUpdateAlertsIndependentOfStorage(t *testing.T) {
	dir := t.TempDir()
	cap := &capture{}
	users := func() map[string]bool { return map[string]bool{"admin": true, "reader": false} }
	c, e := Open(dir, users, cap)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Update("admin", func(p *Profile) error {
		return p.Set(Channel{Kind: "ntfy", Topic: "topic", Label: "updates", Enabled: true, Events: []string{"update"}, URL: "https://push.example.org"}, true)
	}); e != nil {
		t.Fatal(e)
	}
	alerts := []Event{{Category: "update", Title: "有 2 个系统包待更新", Level: "orange", Transition: "packages/old", Detail: "检查更新"}, {Category: "update", Title: "重启", Level: "orange", Transition: "boot/1", Detail: "安排重启"}, {Category: "update", Title: "NAS 新版本", Level: "blue", Transition: "release/1", Detail: "查看详情"}}
	if len(c.Updates(alerts)) != 3 {
		t.Fatal("new notifications")
	}
	c.Alerts(nil)
	c, e = Open(dir, users, cap)
	if e != nil {
		t.Fatal(e)
	}
	if len(c.Updates(alerts)) != 0 {
		t.Fatal("duplicate after restart")
	}
	alerts[0].Transition = "packages/new"
	if len(c.Updates(alerts)) != 1 {
		t.Fatal("new version with same count")
	}
	alerts[1].Transition = "boot/2"
	if len(c.Updates(alerts)) != 1 {
		t.Fatal("reboot marker")
	}
	if _, n := c.Inbox("reader", false, 20); n != 0 {
		t.Fatal("administrator notification leaked")
	}
	for c.process(t.Context()) {
	}
	if len(cap.calls) != 5 {
		t.Fatal(cap.calls)
	}
}
