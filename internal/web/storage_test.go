package web

import (
	"encoding/json"
	"net/http/httptest"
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
	if _, e := s.uploads.Begin("private-job", "tester", "/bay/hold", 30); e != nil {
		t.Fatal(e)
	}
	post(400, host.Request{Op: "unmount", Name: "bay"}, "")
	p = post(200, host.Request{Op: "force-unmount-plan", Name: "bay"}, "").Plan
	if p == nil || !strings.HasPrefix(p.Phrase, "OFFLINE bay ") {
		t.Fatal(p)
	}
	force := host.Request{Op: "force-unmount", Name: "bay", Token: p.Token, Confirm: "no"}
	post(400, force, "")
	force.Confirm = p.Phrase
	post(400, force, "")
	if len(s.uploads.List("private-job")) != 1 {
		t.Fatal("bad confirmation discarded a job")
	}
	p = post(200, host.Request{Op: "force-unmount-plan", Name: "bay"}, "").Plan
	force.Token, force.Confirm = p.Token, p.Phrase
	post(200, force, "")
	if len(s.uploads.List("private-job")) != 0 {
		t.Fatal("job still open")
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

func TestDrainInterruptAndAdmission(t *testing.T) {
	var x volumeIO
	req := httptest.NewRequest("GET", "/read", nil)
	w := httptest.NewRecorder()
	r, leave, err := x.enter(w, req, "/one/sub")
	if err != nil {
		t.Fatal(err)
	}
	other, closeOther, err := x.enter(w, req, "/one_more/file")
	if err != nil {
		t.Fatal(err)
	}
	defer closeOther()
	go func() { <-r.Context().Done(); leave() }()
	live := x.streams("one", true)
	if len(live) != 1 {
		t.Fatal(len(live))
	}
	if _, _, e := x.enter(w, req, "/other", "/one/target"); e == nil {
		t.Fatal("accepted copy to draining pool")
	}
	if e := x.stop(t.Context(), live); e != nil || other.Context().Err() != nil {
		t.Fatal(e)
	}
	x.resume()
	r, leave, err = x.enter(w, req, "/one/file")
	if err != nil {
		t.Fatal(err)
	}
	leave()
	ticket, e := x.preview("actor", "one", "id", []string{"a"}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	v := host.Request{Owner: "actor", Name: "one", Confirm: ticket.Plan.Phrase, Token: ticket.Plan.Token}
	if x.consume(v, "id", []string{"b"}, time.Now()) == nil {
		t.Fatal("fresh upload discarded")
	}
	ticket, e = x.preview("actor", "one", "id", nil, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	v.Token, v.Confirm = ticket.Plan.Token, ticket.Plan.Phrase
	fresh, end, err := x.enter(w, req, "/one/new-file")
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	if x.consume(v, "id", nil, time.Now()) == nil || fresh.Context().Err() != nil {
		t.Fatal("newer download interrupted")
	}
}

func TestReclaimUnpublishedVolume(t *testing.T) {
	_, _, b := fixture(t, true)
	act := func(code int, op, name, pass string, disks []string, p *host.Plan) *host.Plan {
		t.Helper()
		req := host.Request{Op: op, Name: name, Level: "1", Disks: disks}
		if p != nil {
			req.Token = p.Token
			req.Confirm = p.Phrase
		}
		data := b.call(code, "POST", "/api/host", map[string]any{"request": req, "password": pass})
		if code != 200 {
			return nil
		}
		var out host.Reply
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out.Plan
	}
	ds := []string{"sdc", "sdd", "sde"}
	p := act(200, "plan", "cold", "", ds, nil)
	act(200, "commit", "", testPW, nil, p)
	act(400, "reclaim-plan", "cold", "", ds, nil)
	act(200, "unmount", "cold", "", nil, nil)
	p = act(200, "reclaim-plan", "cold", "", ds[1:], nil)
	if p == nil || len(p.Disks) != 2 {
		t.Fatal(p)
	}
	act(401, "reclaim", "cold", "", ds[1:], p)
	act(200, "reclaim", "cold", testPW, ds[1:], p)
	act(400, "reclaim", "cold", testPW, ds[1:], p)
	act(400, "plan", "new", "", ds, nil)
	p = act(200, "reclaim-plan", "", "", ds[:1], nil)
	act(200, "reclaim", "", testPW, ds[:1], p)
	if act(200, "plan", "new", "", ds, nil) == nil {
		t.Fatal("drives still reserved")
	}
}
