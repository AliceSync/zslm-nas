package web

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/host"
)

type nameConflict struct{ *host.Demo }

func (m nameConflict) Do(ctx context.Context, r host.Request) (host.Reply, error) {
	if r.System != nil && r.System.User == "taken" && r.System.Action == "check-new" {
		return host.Reply{}, errors.New("系统账户已存在")
	}
	return m.Demo.Do(ctx, r)
}
func TestReservedLoginDoesNotClaimSystem(t *testing.T) {
	s, _, b := fixture(t, false)
	s.managed = true
	s.host = nameConflict{new(host.Demo)}
	for _, n := range []string{"root", "mysql", "sync", "user", "taken"} {
		b.call(400, "POST", "/api/setup", credential{User: n, Password: testPW})
		if len(s.store.Snapshot().Users) != 0 {
			t.Fatal("rejected name claimed machine")
		}
	}
	reg := parse(t, b.call(200, "POST", "/api/setup", credential{User: "fresh", Password: testPW}))
	if reg["ssh"] != "fresh" || reg["pendingSSH"] != false {
		t.Fatalf("ssh=%v pending=%v", reg["ssh"], reg["pendingSSH"])
	}
	b.csrf = reg["csrf"].(string)
	for _, n := range []string{"mysql", "user", "taken"} {
		b.call(400, "POST", "/api/policy", map[string]any{"revision": s.store.Snapshot().Revision, "action": "addUser", "name": n, "role": "member", "newPassword": testPW})
	}
	if len(s.store.Snapshot().Users) != 1 {
		t.Fatal("saved reserved name")
	}
}

type lateAgent struct {
	*host.Demo
	probes, writes atomic.Int32
}

func (m *lateAgent) Do(ctx context.Context, r host.Request) (host.Reply, error) {
	if r.System != nil {
		switch r.System.Action {
		case "check-new":
			if m.probes.Add(1) < 3 {
				return host.Reply{}, host.ErrUnavailable
			}
		case "activate":
			m.writes.Add(1)
		}
	}
	return m.Demo.Do(ctx, r)
}

func TestSetupWhileAgentStarting(t *testing.T) {
	s, _, b := fixture(t, false)
	s.managed = true
	agent := &lateAgent{Demo: new(host.Demo)}
	s.host = agent
	b.call(200, "POST", "/api/setup", credential{User: "early", Password: testPW})
	b.call(409, "POST", "/api/setup", credential{User: "another", Password: testPW})
	if agent.probes.Load() != 3 || agent.writes.Load() != 1 || len(s.store.Snapshot().Users) != 1 {
		t.Fatalf("unexpected name check or activation count: %d/%d", agent.probes.Load(), agent.writes.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(s.checkAccount(httptest.NewRequestWithContext(ctx, "POST", "/api/setup", nil), "early", false), context.Canceled) {
		t.Fatal("cancelled check retried")
	}
}
