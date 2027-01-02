package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/host"
)

type taskHost struct {
	host.API
	state     addon.Status
	installed atomic.Int32
}

func (h *taskHost) Do(ctx context.Context, v host.Request) (host.Reply, error) {
	if v.Op != "autotask" {
		return h.API.Do(ctx, v)
	}
	if v.Action != "status" {
		return host.Reply{}, os.ErrPermission
	}
	st := h.state
	return host.Reply{AutoTask: &st}, nil
}
func (h *taskHost) InstallAutoTask(ctx context.Context, version, token string, r io.Reader) (addon.Status, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return addon.Status{}, err
	}
	if got, e := addon.Identify(b); e != nil || token != h.state.Token || got.Version != version {
		return addon.Status{}, addon.ErrDigest
	}
	h.installed.Add(1)
	return addon.Status{Version: version, Installed: true, Enabled: true, Data: true, Running: true}, nil
}
func TestAutoTaskPoolErrorDuringUpload(t *testing.T) {
	const warning = "请先在「存储管理 → 应用数据」指定全局或专属存储池"
	backend := &taskHost{state: addon.Status{Token: strings.Repeat("e", 64), StorageError: true, Warning: warning}}
	s := &Server{host: backend}
	size := int64(4 << 20)
	var remaining atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := s.installTask(w, r, session{}, addon.Release{Bytes: size}, backend.state.Token, true)
		n, _ := io.Copy(io.Discard, r.Body)
		remaining.Store(n)
		if err == nil {
			http.Error(w, "unexpected install", 500)
			return
		}
		http.Error(w, err.Error(), 400)
	}))
	defer server.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, server.URL, strings.NewReader(strings.Repeat("a", int(size))))
	if err != nil {
		t.Fatal(err)
	}
	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 400 || strings.TrimSpace(string(b)) != warning || remaining.Load() != 0 || backend.installed.Load() != 0 {
		t.Fatal("lost storage error or installed rejected data", res.StatusCode, string(b), remaining.Load(), err)
	}
}

func TestAddOnDiscoveryWithoutHostCapability(t *testing.T) {
	_, _, b := configuredCoreFixture(t, true)
	var view addOnView
	if err := json.Unmarshal(b.call(200, "GET", addOnPath, nil), &view); err != nil ||
		view.Status == nil || view.Status.Installed || view.Releases == nil || len(view.Releases) != 0 || view.Demo {
		t.Fatalf("unexpected host capabilities %+v, err %v", view, err)
	}
	b.call(403, "GET", addOnPath+"/frame?id="+strings.Repeat("a", 32), nil)
	b.call(403, "POST", addOnPath+"/request", addon.Request{Method: "GET", Path: "/api/state"})
	b.call(403, "POST", addOnPath, map[string]string{"action": "start"})
	b.call(403, "PUT", addOnPath, "test")
}

func TestAdminAddOnBoundary(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "mnt")
	if err := os.MkdirAll(filepath.Join(root, "local/data"), 0700); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("c", 64)
	backend := &taskHost{API: host.NewDemo(root), state: addon.Status{Token: token}}
	s, e := New(Config{Dir: dir, Volumes: root, Host: backend})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	b := makeBrowser(t, ts)
	b.call(401, "GET", addOnPath, nil)
	b.csrf = parse(t, b.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))["csrf"].(string)
	b.call(200, "POST", "/api/policy", map[string]any{"revision": s.store.Snapshot().Revision, "action": "addUser", "name": "reader", "role": "member", "newPassword": testPW})
	member := makeBrowser(t, ts)
	member.csrf = parse(t, member.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	for _, c := range []struct{ method, tail string }{{"GET", ""}, {"GET", "/frame?id=" + token[:32]}, {"POST", ""}, {"POST", "/request"}, {"PUT", ""}} {
		member.call(403, c.method, addOnPath+c.tail, nil)
	}
	b.call(403, "POST", "/api/host", map[string]any{"request": map[string]any{"op": "autotask", "action": "stop", "token": token}})
	b.call(403, "GET", addOnPath+"/frame?id="+token[:32], nil, "Sec-Fetch-Dest", "document")
	b.call(403, "GET", addOnPath+"/frame?id=bad", nil)
	b.call(403, "POST", addOnPath, map[string]any{"action": "stop", "token": token}, "X-CSRF-Token", "wrong")
	var list addOnView
	if e = json.Unmarshal(b.call(200, "GET", addOnPath, nil), &list); e != nil || list.Status == nil || list.Status.Token != token || list.Demo || len(list.Releases) == 0 {
		t.Fatal(e)
	}
	b.call(400, "POST", addOnPath+"/request", addon.Request{Method: "PUT", Path: "/api/permissions/private", Body: "{}"})
	b.call(400, "POST", addOnPath, map[string]any{"action": "install", "token": token, "version": "latest"})
	b.call(400, "POST", addOnPath, map[string]any{"action": "install", "token": token, "version": list.Releases[0].Version, "url": "http://localhost"})
	b.call(400, "PUT", addOnPath, "bad", "X-Addon-Version", list.Releases[0].Version, "X-Addon-Revision", token)
	if !s.autoTask.begin("测试", 100) {
		t.Fatal("busy before start")
	}
	s.autoTask.loaded(50)
	busy := parse(t, b.call(200, "GET", addOnPath, nil))
	if busy["operation"].(map[string]any)["loaded"] != float64(50) {
		t.Fatal("progress")
	}
	b.call(429, "POST", addOnPath, map[string]any{"action": "stop", "token": token})
	s.autoTask.end()
	if backend.installed.Load() != 0 {
		t.Fatal("unreviewed upload crossed privilege boundary")
	}
	if path := os.Getenv("ZSLMNAS_AUTOTASK_ARCHIVE"); path != "" {
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		b.call(200, "PUT", addOnPath, string(raw), "X-Addon-Version", list.Releases[0].Version, "X-Addon-Revision", token)
		if backend.installed.Load() != 1 {
			t.Fatal("upload")
		}
	}
}

// Exercise the production HTTP handler and the NAS's stored proxy profile.
// The test agent only identifies the binary in memory. It cannot install or
// execute any program. External HTTPS is strictly opt-in.
func TestAddOnWebDownload(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "mnt")
	if err := os.MkdirAll(filepath.Join(root, "local/data"), 0700); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("d", 64)
	backend := &taskHost{API: host.NewDemo(root), state: addon.Status{Token: token}}
	s, e := New(Config{Dir: dir, Volumes: root, Host: backend, Managed: true})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	b := makeBrowser(t, ts)
	b.csrf = parse(t, b.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))["csrf"].(string)
	setProxy := func(address string) {
		t.Helper()
		cfg := appliance.Default()
		cfg.Proxy = address
		cfg.Network.Required = address != ""
		cfg.Network.GitHubProxyDNS = address != ""
		out := parse(t, b.call(200, "POST", "/api/system", map[string]any{"action": "network", "settings": cfg}))
		b.call(200, "POST", "/api/system", map[string]any{"action": "network-keep", "trialId": out["trialId"]})
	}
	var requests atomic.Int32
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "CONNECT" || r.Host != "github.com:443" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" {
			t.Error("unexpected proxy request or credentials")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(denied.Close)
	setProxy(denied.URL)
	req := map[string]string{"action": "install", "version": addon.Releases()[0].Version, "token": token}
	bad := b.call(400, "POST", addOnPath, req)
	if requests.Load() != 1 || backend.installed.Load() != 0 || s.autoTask.current() != nil || strings.Contains(string(bad), denied.URL) {
		t.Fatal("proxy failure did not stop installation cleanly")
	}
	if os.Getenv("ZSLMNAS_AUTOTASK_ONLINE") != "1" {
		return
	}
	setProxy(os.Getenv("ZSLMNAS_AUTOTASK_PROXY"))
	b.client.Timeout = 4 * time.Minute
	var saved addOnView
	if err := json.Unmarshal(b.call(200, "POST", addOnPath, req), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status == nil || !saved.Status.Running || saved.Status.Version != req["version"] || backend.installed.Load() != 1 || s.autoTask.current() != nil {
		t.Fatal("verified download did not reach the agent")
	}
}
