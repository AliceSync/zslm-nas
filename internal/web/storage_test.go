package web

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func TestStorageAuthLifecycle(t *testing.T) {
	s, _, b := fixture(t, true)
	post := func(code int, r host.Request, password string) host.Reply {
		t.Helper()
		data := b.call(code, "POST", "/api/host", map[string]any{"request": r, "password": password})
		var reply host.Reply
		if code == 200 {
			if e := json.Unmarshal(data, &reply); e != nil {
				t.Fatal(e)
			}
		}
		return reply
	}
	policy := host.HealthPolicy{Interval: 12, Temperature: 58}
	post(200, host.Request{Op: "smart-settings", Health: &policy}, "")
	rep := post(200, host.Request{Op: "smart-scan"}, "")
	if rep.Health == nil || rep.Health.Policy != policy || len(rep.Health.Readings) == 0 {
		t.Fatal("missing health readings")
	}
	post(403, host.Request{Op: "delete-plan", Name: "local"}, "")
	r := host.Request{Op: "plan", Name: "bay", Level: "single", Disks: []string{"sdc"}, Owner: "forged"}
	p := post(200, r, "").Plan
	if p == nil || p.Level != "single" || len(p.Disks) != 1 {
		t.Fatal(p)
	}
	commit := host.Request{Op: "commit", Token: p.Token, Confirm: p.Phrase}
	post(401, commit, "")
	post(200, commit, testPW)
	post(200, host.Request{Op: "discover"}, "")
	post(403, host.Request{Op: "unmount", Name: "local"}, "")
	post(200, host.Request{Op: "unmount", Name: "bay"}, "")
	off := post(200, host.Request{Op: "smart-scan"}, "")
	if !slices.ContainsFunc(off.Volumes, func(v host.Volume) bool { return v.Name == "bay" && !v.Mounted && v.Stage == "offline" }) {
		t.Fatal("manual unmount lost")
	}
	post(200, host.Request{Op: "mount", Name: "bay"}, "")
	preview := host.Request{Op: "delete-plan", Name: "bay"}
	if e := s.store.Update(func(st *model.State) error {
		st.Rules = append(st.Rules, model.Rule{Path: "/bay/photos", Subject: "user:tester", Allow: model.All})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	post(409, preview, "")
	if e := s.store.Update(func(st *model.State) error { st.Rules = nil; return nil }); e != nil {
		t.Fatal(e)
	}
	destroy := post(200, preview, "").Plan
	if destroy == nil || !strings.HasPrefix(destroy.Phrase, "DELETE bay ") {
		t.Fatal(destroy)
	}
	remove := host.Request{Op: "delete", Name: "bay", Confirm: destroy.Phrase, Token: destroy.Token}
	post(401, remove, "bad")
	post(200, remove, testPW)
	post(400, remove, testPW)
	inventory := post(200, host.Request{Op: "smart-scan"}, "")
	if slices.ContainsFunc(inventory.Volumes, func(v host.Volume) bool { return v.Name == "bay" }) {
		t.Fatal("deleted volume returned")
	}
	if p := post(200, host.Request{Op: "plan", Name: "lake", Level: "zfs-mirror", Disks: []string{"sdc", "sdd"}}, "").Plan; p == nil || p.Capacity <= 0 {
		t.Fatal(p)
	}
}

func TestPoolHealthNotices(t *testing.T) {
	h := host.Reply{Volumes: []host.Volume{{Name: "bay", Level: "single", Stage: "ready", Mounted: true}, {Name: "sea", Level: "zfs-mirror", PoolState: "ONLINE", Stage: "ready", Mounted: true}}}
	check := func() []alert {
		return assess(h, false, []vault.Entry{{Name: "local"}, {Name: "bay"}, {Name: "sea"}}, nil, time.Now(), time.Time{}, false)
	}
	if got := check(); len(got) > 0 {
		t.Fatal(got)
	}
	h.Health = &host.HealthReport{Readings: []host.Reading{{Name: "sda", State: "ok"}, {Name: "sdb", State: "failed"}, {Name: "sdc", State: "warning"}}}
	h.Volumes[0].Protection = "SMART"
	h.Volumes[1].PoolState = "DEGRADED"
	got := check()
	if len(got) != 4 || got[0].Level != "red" || got[2].Level != "red" || got[3].Level != "orange" {
		t.Fatal(got)
	}
}
