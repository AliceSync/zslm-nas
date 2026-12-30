package host

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/ups"
)

func TestHIDListAndDriverFile(t *testing.T) {
	const rules = `# APC  - usbhid-ups
ATTR{idVendor}=="051d", ATTR{idProduct}=="0002", MODE="664", GROUP="nut"
# UPS - nutdrv_qx
ATTR{idVendor}=="0001", ATTR{idProduct}=="0000", MODE="664", GROUP="nut"
# Different
ATTR{idVendor}=="0001", ATTR{idProduct}=="abcd", MODE="664", GROUP="nut"
`
	ids := supportedHID(rules)
	if len(ids) != 1 || !ids["051d:0002"] {
		t.Fatal(ids)
	}
	d, e := driverConfig(ups.Policy{Mode: "usb", USB: "051d:0002"})
	if e != nil || !strings.Contains(string(d), "driver = usbhid-ups\n  port = auto\n  vendorid = 051d\n  productid = 0002") {
		t.Fatal(string(d), e)
	}
	if _, e = driverConfig(ups.Policy{Mode: "usb", USB: "051d:0002\n    driver = dummy-ups"}); e == nil {
		t.Fatal("injected driver")
	}
}
func TestUPSGuard(t *testing.T) {
	now := time.Now()
	p := ups.Policy{Mode: "usb", USB: "051d:0002"}
	status := newUPS(p)
	status.Checked = &now
	status.Reading = &ups.Reading{Status: "OL"}
	p.Shutdown = true
	req := Request{Op: "ups", Action: "save", Token: status.Token, UPS: &p, Confirm: "UPS-SHUTDOWN"}
	if verifiedPolicy(req, status) != nil {
		t.Fatal("monitored device not accepted")
	}
	for _, change := range []func(*Request, *UPSStatus){
		func(q *Request, _ *UPSStatus) { q.Confirm = "" }, func(q *Request, _ *UPSStatus) { q.Token = "stale" },
		func(q *Request, _ *UPSStatus) { q.UPS.USB = "051d:0001" }, func(_ *Request, s *UPSStatus) { s.Warning = "fault" },
		func(_ *Request, s *UPSStatus) { s.Reading = nil }, func(_ *Request, s *UPSStatus) { s.Checked = nil },
		func(_ *Request, s *UPSStatus) { s.Reading = &ups.Reading{Battery: true} },
		func(_ *Request, s *UPSStatus) { v := now.Add(-time.Minute); s.Checked = &v },
	} {
		q, s, policy := req, *status, p
		q.UPS = &policy
		change(&q, &s)
		if verifiedPolicy(q, &s) == nil {
			t.Fatal("unsafe shutdown policy accepted")
		}
	}
}
func TestUPSMonitorFailClosed(t *testing.T) {
	m := &Machine{}
	ctx := context.Background()
	m.ups.status.Store(newUPS(ups.Policy{Mode: "network", Host: "10.0.0.1", Name: "rack", Server: "ups.local", TLS: true, Shutdown: true, Delay: 30}))
	count := 0
	power := func(context.Context, ups.Policy) error { count++; return errors.New("busy") }
	failure := false
	read := func(context.Context, ups.Policy) (ups.Reading, error) {
		if failure {
			return ups.Reading{}, errors.New("disconnected")
		}
		return ups.Reading{Battery: true, Low: true, Status: "OB LB"}, nil
	}
	for i := 0; i < 10; i++ {
		m.sampleUPS(ctx, read, power)
	}
	if count != 0 || m.upsInfo(false).Policy.Host != "" || m.upsInfo(false).Policy.Server != "" || m.upsInfo(false).Token != "" || m.upsInfo(false).Since == nil {
		t.Fatal("fast samples authorized shutdown or health leaked settings")
	}
	failure = true
	m.sampleUPS(ctx, read, power)
	status := m.upsInfo(false)
	if count != 0 || status.Reading != nil || status.Since != nil || status.Warning == "" {
		t.Fatal("no stale guard")
	}
}
