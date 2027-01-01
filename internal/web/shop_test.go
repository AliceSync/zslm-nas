package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

func TestAppAssignmentAndUserBoundaries(t *testing.T) {
	s, ts, admin := fixture(t, true)
	s.shop.service = shop.NewDemo()
	admin.call(200, "POST", "/api/policy", map[string]any{"revision": s.store.Snapshot().Revision, "action": "addUser", "role": "member", "name": "reader", "newPassword": testPW})
	user := makeBrowser(t, ts)
	user.csrf = parse(t, user.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	const uri = "/api/shop"
	read := func(b *browser) shopView {
		t.Helper()
		var v shopView
		if err := json.Unmarshal(b.call(200, "GET", uri, nil), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if len(read(user).Packages) != 0 {
		t.Fatal("unassigned software")
	}
	st := read(admin)
	p := st.Packages[0]
	data := shopInput{Action: "grant", Revision: st.Revision, ID: p.Manifest.ID, Digest: p.Digest, Token: st.Token}
	data.Grant = &model.Instance{User: "reader", App: data.ID, Digest: data.Digest, Enabled: true, Network: netcfg.AppNetwork{Mode: "off", Route: netcfg.Route{Mode: "inherit"}}}
	g := data.Grant
	user.call(403, "POST", uri, data)
	user.call(403, "PUT", uri, "denied")
	g.Network.Mode = "public"
	admin.call(400, "POST", uri, data)
	g.Network.Mode = "off"
	g.Directories = []model.Directory{{Path: "/local/user/tester", Access: model.Browse | model.Create}}
	admin.call(403, "POST", uri, data)
	g.Directories[0].Path = "/local/user/reader"
	g.Directories[0].Access = model.All
	admin.call(400, "POST", uri, data)
	g.Directories[0].Access = model.Browse
	admin.call(200, "POST", uri, data)
	admin.call(409, "POST", uri, data)
	st = read(user)
	if st.Manage || len(st.Packages) != 1 || len(st.Keys) != 0 || len(st.Users) != 0 || len(st.Instances) != 1 || st.Instances[0].User != "reader" || st.Packages[0].Data != "" {
		t.Fatal("catalog or instance exposure")
	}
	id := st.Instances[0].ID
	run := shopInput{Action: "run", ID: data.ID, Token: data.Token, Digest: p.Digest, Event: &appEvent{Action: "save", Input: "用户记录"}}
	user.call(200, "POST", uri, run)
	admin.call(403, "POST", uri, run)
	run.Event = &appEvent{Action: "export", Folder: "/local/user/reader"}
	user.call(403, "POST", uri, run)
	run.Action = "browse"
	user.call(200, "POST", uri, run)
	run.Event.Folder = "/local/user/tester"
	user.call(403, "POST", uri, run)
	run.Event.Folder = "/local/user/reader"
	run.Action = "run"
	g.ID = id
	g.Directories[0].Access |= model.Create
	data.Revision = st.Revision
	admin.call(200, "POST", uri, data)
	user.call(200, "POST", uri, run)
	user.call(409, "POST", uri, run)
	if got := user.call(200, "GET", "/api/content?path=/local/user/reader/便笺.txt", nil); !bytes.Equal(got, []byte("用户记录")) {
		t.Fatal("wrong content")
	}
	g.Enabled = false
	data.Revision = read(admin).Revision
	admin.call(200, "POST", uri, data)
	user.call(403, "POST", uri, run)
	if len(read(user).Instances) != 0 || s.store.Snapshot().Can(g.Principal(), "/local/user/reader", model.Browse) {
		t.Fatal("revocation lost")
	}
}

type blockingStore struct {
	shop.Transport
	started chan struct{}
}

func (p blockingStore) Shop(ctx context.Context, c shop.Command, in io.Reader) (shop.Result, error) {
	if c.Op != "run" {
		return p.Transport.Shop(ctx, c, in)
	}
	close(p.started)
	<-ctx.Done()
	return shop.Result{}, ctx.Err()
}

func TestAppCancellationOnPolicyChange(t *testing.T) {
	s, ts, b := fixture(t, true)
	service := blockingStore{shop.NewDemo(), make(chan struct{})}
	s.shop.service = service
	st, _ := s.shopStatus(t.Context())
	p := st.Packages[0]
	g := model.Instance{User: "tester", App: p.Manifest.ID, Digest: p.Digest, Enabled: true, Network: netcfg.AppNetwork{Mode: "off", Route: netcfg.Route{Mode: "inherit"}}}
	if err := s.configureInstance(t.Context(), g, p, s.store.Snapshot().Revision); err != nil {
		t.Fatal(err)
	}
	// Use a real session to verify cancellation of the worker's parent context.
	body, _ := json.Marshal(shopInput{Token: st.Token, ID: g.App, Digest: g.Digest, Action: "run", Event: &appEvent{Action: "open"}})
	req, _ := http.NewRequest("POST", ts.URL+"/api/shop", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZSLM-NAS", "1")
	req.Header.Set("X-CSRF-Token", b.csrf)
	done := make(chan error, 1)
	go func() {
		resp, err := b.client.Do(req)
		if err == nil {
			if resp.StatusCode == 200 {
				err = os.ErrPermission
			}
			resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-service.started:
	case e := <-done:
		t.Fatalf("not started %v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("start timeout")
	}
	if err := s.releaseGrants(g.App); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker still running")
	}
}

type componentRoutes struct {
	host.API
	trial string
}

func (h *componentRoutes) Do(_ context.Context, r host.Request) (host.Reply, error) {
	if r.Op != "appliance" || r.System == nil || r.System.Action != "proxy" {
		return host.Reply{}, os.ErrPermission
	}
	return host.Reply{System: &appliance.Status{TrialID: h.trial, Settings: appliance.Default()}}, nil
}

func TestNetworkChangeCancelsAppsAndBlocksTrials(t *testing.T) {
	h := &componentRoutes{}
	s := &Server{managed: true, host: h, networkChanged: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := s.watchNetwork(ctx, cancel); err != nil {
		t.Fatal(err)
	}
	_, before, err := s.componentNetwork(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.networkMu.Lock()
	s.invalidateNetwork()
	_, _, raced := s.componentNetwork(t.Context())
	s.networkMu.Unlock()
	if raced == nil {
		t.Fatal("stale policy allowed")
	}
	for _, end := range []<-chan struct{}{ctx.Done(), before} {
		select {
		case <-end:
		case <-time.After(time.Second):
			t.Fatal("old route not revoked")
		}
	}
	h.trial = "trial"
	if _, _, err := s.componentNetwork(t.Context()); err == nil {
		t.Fatal("trial issued to app")
	}
	h.trial = ""
	_, after, err := s.componentNetwork(t.Context())
	if err != nil || after == before || after == nil {
		t.Fatal(err)
	}
	select {
	case <-after:
		t.Fatal("new route already revoked")
	default:
	}
}
