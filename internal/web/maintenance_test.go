package web

import (
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/appliance"
)

func TestMaintenanceAlerts(t *testing.T) {
	var m maintenanceAlerts
	good := appliance.Status{Managed: true, Enrolled: true, TrustedSources: true, RootLocked: true, Timer: "active", Settings: appliance.Default()}
	good.Settings.Proxy = "http://do-not-send.invalid:3128"
	good.SSH = "gna-private"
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
