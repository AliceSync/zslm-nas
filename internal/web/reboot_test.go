package web

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/secure"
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

type missingPowerAck struct {
	host.API
	calls atomic.Int32
}

func (m *missingPowerAck) Do(ctx context.Context, r host.Request) (host.Reply, error) {
	if r.Op != "power" {
		return m.API.Do(ctx, r)
	}
	if m.calls.Add(1) == 1 {
		return host.Reply{}, errors.New("another operation in progress")
	}
	return host.Reply{}, host.ErrPowerUnconfirmed
}

func TestPowerRefusalAndUncertainDispatch(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "volumes")
	if err := os.MkdirAll(filepath.Join(root, "local/data"), 0700); err != nil {
		t.Fatal(err)
	}
	m := &missingPowerAck{API: host.NewDemo(root)}
	s, err := New(Config{Dir: dir, Managed: true, Volumes: root, Host: m})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	b := makeBrowser(t, ts)
	b.csrf = parse(t, b.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))["csrf"].(string)
	const probe = "/api/reboot-status"
	ticket := secure.Random(24)
	cmd := map[string]string{"action": "reboot", "confirm": "REBOOT", "watch": ticket}
	b.call(400, "POST", "/api/power", cmd)
	b.call(404, "GET", probe, nil, "X-ZSLM-Reboot", ticket)
	s.powerGate.Lock()
	b.call(400, "POST", "/api/power", cmd)
	s.powerGate.Unlock()
	// A short in-flight write should not cause a spurious rejection.
	s.writeGate.RLock()
	time.AfterFunc(50*time.Millisecond, s.writeGate.RUnlock)
	b.call(504, "POST", "/api/power", cmd)
	if m.calls.Load() != 2 {
		t.Fatal("unexpected power command count", m.calls.Load())
	}
	if parse(t, b.call(200, "GET", probe, nil, "X-ZSLM-Reboot", ticket))["rebooted"] != false {
		t.Fatal("same kernel")
	}
	var recovered rebootWatch
	recovered.load(dir)
	recovered.boot = secure.Digest("a different kernel")
	v, err := recovered.check(ticket)
	if err != nil || v.(map[string]bool)["rebooted"] != true {
		t.Fatal("lost boot receipt", err)
	}
}
