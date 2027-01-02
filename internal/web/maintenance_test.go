package web

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/notify"
	"github.com/AliceSync/zslm-nas/internal/version"
)

func TestMaintenanceAlerts(t *testing.T) {
	var m maintenanceAlerts
	good := appliance.Status{Managed: true, Enrolled: true, TrustedSources: true, RootLocked: true, Timer: "active", Settings: appliance.Default()}
	good.Settings.Proxy = "http://do-not-send.invalid:3128"
	good.SSH = "private"
	m.record(good)
	if len(m.appendTo(nil)) != 0 {
		t.Fatal("unexpected warning")
	}
	bad := good
	bad.Timer = "inactive"
	bad.RootLocked = false
	bad.TrustedSources = false
	bad.Reboot = true
	bad.Report.Status = "error"
	bad.Report.Message = "private-log"
	m.record(bad)
	rows := m.appendTo(nil)
	if len(rows) != 5 {
		t.Fatal(rows)
	}
	for _, a := range rows {
		if a.App != "system" || strings.Contains(a.Detail+a.Title, "private") || strings.Contains(a.Detail+a.Title, "do-not-send") {
			t.Fatal("sensitive data in warning", a)
		}
	}
	good.Report = appliance.Report{Status: "ok", Count: 37}
	good.Settings.Mode = "notify"
	m.record(good)
	if rows = m.appendTo(nil); len(rows) != 1 || !strings.Contains(rows[0].Title, "37") {
		t.Fatal(rows)
	}
	good.Settings.Mode = "off"
	good.Report = appliance.Report{}
	good.Timer = "inactive"
	m.record(good)
	if len(m.appendTo(nil)) != 0 {
		t.Fatal("timer deliberately disabled")
	}
	good.Enrolled = false
	m.record(good)
	if rows = m.appendTo(nil); len(rows) != 1 || !strings.Contains(rows[0].Title, "激活") {
		t.Fatal(rows)
	}
}

func TestUpdateKeysSurviveOtherPackageTasks(t *testing.T) {
	var m maintenanceAlerts
	st := appliance.Status{Enrolled: true, RootLocked: true, TrustedSources: true, Settings: appliance.Default(), Timer: "active", Reboot: true, BootID: "current", Report: appliance.Report{Kind: "package-plan", Status: "running", Snapshot: "packages", Count: 2}}
	m.record(st)
	rows := m.appendTo(nil)
	if len(rows) != 2 || rows[0].updateKey != "packages/packages" || rows[1].updateKey != "reboot/current" || rows[0].Tab != "deb" {
		t.Fatal(rows)
	}
}

type updateSink chan string

func (out updateSink) Deliver(ctx context.Context, _ notify.Mail, ch notify.Channel, title, body string) error {
	select {
	case out <- ch.Kind + " " + title + " " + body:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestAutomaticUpdateDelivery(t *testing.T) {
	out := make(updateSink, 16)
	s, _, _ := fixtureNotify(t, true, out)
	if err := s.inbox.Update("tester", func(p *notify.Profile) error {
		return p.Set(notify.Channel{Kind: "ntfy", Label: "updates", URL: "https://push.example.org", Topic: "updates", Enabled: true, Events: []string{"update"}}, true)
	}); err != nil {
		t.Fatal(err)
	}
	release := releaseVersions{Latest: "10.2.4", Installer: "10.2.4"}
	// Also exercise a new build of an unchanged version when testing
	// with the packaging scripts' linker flags.
	if b := version.Current(); b.Source != "" {
		at, err := time.Parse(time.RFC3339, b.At)
		if err != nil {
			t.Fatal(err)
		}
		release = releaseVersions{Latest: Version, Installer: Version, BuildStamp: fmt.Sprintf("%d.local.%s", at.Unix()+2, strings.Repeat("ab", 32))}
	}
	calls := 0
	s.releases.fetch = func(context.Context, netcfg.Profile) (releaseVersions, error) { calls++; return release, nil }
	if view := s.checkReleases(t.Context(), true); !view.Available || release.BuildStamp != "" && view.LatestBuild == "" {
		t.Fatal("release not detected", view)
	}
	st := appliance.Status{Enrolled: true, TrustedSources: true, RootLocked: true, Settings: appliance.Default(), Timer: "active", Reboot: true, BootID: "turn1",
		Report: appliance.Report{Status: "ok", Count: 12, Snapshot: "batch1", Message: "private-command-output"}}
	st.Settings.Proxy = "http://private-proxy.invalid:443"
	s.maintenance.record(st)
	for range 3 {
		s.checkReleases(t.Context(), true)
		s.pushUpdates()
	}
	if calls != 1 {
		t.Fatal("repeated network calls", calls)
	}
	wait := time.NewTimer(10 * time.Second)
	defer wait.Stop()
	next := func() string {
		t.Helper()
		select {
		case text := <-out:
			if !strings.HasPrefix(text, "ntfy ") || strings.Contains(text, "private-") {
				t.Fatal("wrong or sensitive notification", text)
			}
			return text
		case <-wait.C:
			t.Fatal("delivery timeout")
		}
		return ""
	}
	combined := next() + next() + next()
	for _, word := range []string{"12 个系统包待更新", "更新后需要重启", "已发布"} {
		if !strings.Contains(combined, word) {
			t.Fatal("missing alert", word, combined)
		}
	}
	if release.BuildStamp != "" && !strings.Contains(combined, "构建") {
		t.Fatal("no build ID")
	}
	st.Report.Snapshot = "batch2"
	s.maintenance.record(st)
	s.pushUpdates()
	if !strings.Contains(next(), "12 个系统包待更新") {
		t.Fatal("same count but newer package versions not pushed")
	}
	rows, _ := s.inbox.Inbox("tester", true, 20)
	var n int
	for _, row := range rows {
		if row.Category == "update" {
			n++
		}
	}
	if n != 4 {
		t.Fatal("repeated push", n)
	}
	if rows, _ := s.inbox.Inbox("member", false, 20); len(rows) > 0 {
		t.Fatal("admin-only updates visible to member")
	}
}
