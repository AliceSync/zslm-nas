package web

import (
	"context"
	"errors"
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
