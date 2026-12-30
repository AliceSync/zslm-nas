package web

import (
	"github.com/AliceSync/zslm-nas/internal/secure"
	"strings"
	"testing"
	"time"
)

func TestRebootPollBoundToKernelAndTab(t *testing.T) {
	s, _, b := fixture(t, false)
	token := secure.Random(24)
	if err := s.reboot.arm(token); err != nil {
		t.Fatal(err)
	}
	b.call(404, "GET", "/api/reboot-status", nil)
	b.call(404, "GET", "/api/reboot-status", nil, "X-ZSLM-Reboot", secure.Random(24))
	if parse(t, b.call(200, "GET", "/api/reboot-status", nil, "X-ZSLM-Reboot", token))["rebooted"] != false {
		t.Fatal("premature completion")
	}
	var after rebootWatch
	after.load(s.dir)
	probe := func(want bool) {
		v, e := after.check(token)
		if e != nil || v.(map[string]bool)["rebooted"] != want {
			t.Fatal(v, e)
		}
	}
	probe(false)
	after.boot = strings.Repeat("0", 64)
	probe(true)
	after.until = time.Now().Add(-time.Minute)
	if _, err := after.check(token); err == nil {
		t.Fatal("expired ticket")
	}
	s.reboot.clear()
	b.call(404, "GET", "/api/reboot-status", nil, "X-ZSLM-Reboot", token)
}
