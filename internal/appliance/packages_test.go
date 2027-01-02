package appliance

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestMaintenanceSchedule(t *testing.T) {
	m := harness(t)
	cfg := Default()
	cfg.Schedule = Schedule{At: "01:08", Days: []string{"Fri", "Mon"}, Releases: true}
	if e := m.changeSettings(cfg); e != nil {
		t.Fatal(e)
	}
	saved, e := m.settings()
	if e != nil || !saved.Schedule.Releases || !m.scheduleMatches(saved.Schedule) || !slices.Equal(saved.Schedule.Days, []string{"Mon", "Fri"}) {
		t.Fatal(saved, e)
	}
	if !saved.Schedule.Due(time.Date(2026, 12, 28, 1, 8, 44, 0, time.UTC)) || saved.Schedule.Due(time.Date(2026, 12, 29, 1, 8, 44, 0, time.UTC)) {
		t.Fatal("weekday mismatch")
	}
	b, err := os.ReadFile(m.path(timerPath))
	if err != nil || string(b) != "[Timer]\nOnCalendar=\nOnCalendar=Mon,Fri *-*-* 01:08:00\n" {
		t.Fatal(string(b), err)
	}
	if len(m.calls) != 2 || !slices.Equal(m.calls[1], []string{systemctl, "restart", timerUnit}) {
		t.Fatal(m.calls)
	}
	for _, bad := range []Schedule{{At: "1:00"}, {At: "24:00"}, {At: "03:00\nUnit=x"}, {Days: []string{"Wed", "Wed"}}, {Days: []string{}}, {Days: []string{"*", "Mon"}}} {
		cfg.Schedule = bad
		if e = m.changeSettings(cfg); e == nil {
			t.Error(bad)
		}
	}
	if len(m.calls) != 2 {
		t.Fatal("invalid schedule executed")
	}
	cfg.Schedule = defaultSchedule()
	m.fail = "restart"
	if e = m.changeSettings(cfg); e == nil || !m.scheduleMatches(saved.Schedule) {
		t.Fatal("failed to restore timer", e)
	}
	m.fail = ""
	if e = os.WriteFile(m.path(timerPath), []byte("external"), 0644); e != nil {
		t.Fatal(e)
	}
	if m.changeSettings(cfg) == nil || m.maintain(t.Context(), "daily") == nil {
		t.Fatal("unmanaged timer accepted")
	}
}

func TestPackagePlanInput(t *testing.T) {
	for _, bad := range []string{"", "../local.deb", "-y", "--allow-unauthenticated", "bash-", "foo=1.2", "./evil", "foo:arm64", "?name(.*)", "a*", "a/b", "foo\nbar", "sudo bash", "zslm-nas", "zslm-nas-server", "a. ", "A", "foo;bar"} {
		if (Selection{Names: []string{bad}}).valid() {
			t.Error("bad package accepted", bad)
		}
	}
	if (Selection{Names: []string{"nano", "nano"}}).valid() {
		t.Fatal("duplicate")
	}
	s := Selection{Names: []string{"g++", "liblz4-1"}}
	result, e := candidates("liblz4-1:amd64:\n  Installed: 1.4\n  Candidate: 1:1.9.4-4\n  Version table:\n *** 1:1.9.4-4 500\ng++:\n  Candidate: 14.2", s)
	if e != nil || !slices.Equal(result, []string{"install", "g++=14.2", "liblz4-1=1:1.9.4-4"}) {
		t.Fatal(result, e)
	}
	for _, raw := range []string{"", "nano:\n  Candidate: (none)", "foreign:\n  Candidate: 1", "nano:\n  Candidate: 1\n  Candidate: 2", "nano:\n  Candidate: 1\nnano:\n  Candidate: 3", "nano:\n  Candidate: 1 --option", "nano:\n  Candidate: ../x"} {
		if _, err := candidates(raw, Selection{Names: []string{"nano"}}); err == nil {
			t.Error("unsafe candidate accepted", raw)
		}
	}
	for _, bad := range []string{"Inst zslm-nas (0.6 Debian)", "Inst dep (../filename)", "Remv nano", "Purg sudo"} {
		if _, err := parsePlan(bad); err == nil {
			t.Error(bad)
		}
	}
}

func TestPackagePlanReviewAndRecheck(t *testing.T) {
	for _, edit := range []string{"complete", "version", "newdep", "remove", "expired", "owner", "selectedUpgrade", "unknownUpgrade"} {
		t.Run(edit, func(t *testing.T) {
			m := harness(t)
			name := "nano"
			if edit == "selectedUpgrade" {
				name = "linux-image-amd64"
			}
			m.policy = name + ":\n  Installed: 1\n  Candidate: 2\n"
			m.plan = "Inst " + name + " [1] (2 Debian:13.1/stable [amd64])\nInst dep (4.2-1 Debian)\n"
			preview := Request{Action: "package-plan", Selection: Selection{Names: []string{name}, Upgrade: strings.HasSuffix(edit, "Upgrade")}, Owner: secure.Random(32)}
			if err := m.enqueue(preview); err != nil {
				t.Fatal(err)
			}
			e := m.maintain(t.Context(), "manual")
			if edit == "unknownUpgrade" {
				if e == nil {
					t.Fatal("fresh install accepted as upgrade")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			report, e := m.currentReport(t.Context())
			if e != nil || report.Plan == nil || report.Changed != 0 || len(report.Plan.Changes) != 2 {
				t.Fatal(report, e)
			}
			for _, call := range m.calls {
				if slices.Contains(call, "-y") {
					t.Fatal("installed during preview")
				}
			}
			apply := Request{Action: "package-apply", PlanID: report.Plan.ID, Owner: preview.Owner}
			switch edit {
			case "version":
				m.plan = strings.Replace(m.plan, "(2 ", "(3 ", 1)
			case "newdep":
				m.plan += "Inst other (3.0 Debian)\n"
			case "remove":
				m.plan += "Remv previous\n"
			case "expired":
				report.Plan.Until = time.Now().Add(-time.Minute)
				if e = m.report(report); e != nil {
					t.Fatal(e)
				}
			case "owner":
				apply.Owner = secure.Random(32)
			}
			err := m.enqueue(apply)
			if edit == "expired" || edit == "owner" {
				if !errors.Is(err, errChangedPlan) {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			err = m.maintain(t.Context(), "manual")
			authorized := edit == "complete" || edit == "selectedUpgrade"
			if (err == nil) != authorized {
				t.Fatal(edit, err)
			}
			installed := 0
			for _, call := range m.calls {
				if slices.Contains(call, "-y") {
					installed++
					if !slices.Contains(call, name+"=2") || slices.Contains(call, "--only-upgrade") != preview.Selection.Upgrade {
						t.Error(call)
					}
				}
			}
			if (installed == 1) != authorized || installed > 1 {
				t.Error("unexpected change", installed)
			}
			if err = m.enqueue(apply); err == nil {
				t.Fatal("replay")
			}
		})
	}
}

func TestSeparateReleaseTime(t *testing.T) {
	s, e := (Schedule{At: "00:20", Days: []string{"Tue"}, ReleaseAt: "08:05", Releases: true}).normalized()
	if e != nil {
		t.Fatal(e)
	}
	now := time.Date(2027, 1, 1, 8, 5, 0, 0, time.UTC)
	if s.Due(now) || !s.ReleaseDue(now) || s.ReleaseDue(now.Add(-time.Minute)) || !s.ReleaseDue(now.Add(time.Hour)) {
		t.Fatal(s)
	}
	s.Releases = false
	if s.ReleaseDue(now) {
		t.Fatal("disabled")
	}
	s.ReleaseAt = "25:00"
	if _, e = s.normalized(); e == nil {
		t.Fatal("invalid release time")
	}
}
