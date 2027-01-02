package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestDockerUntrustedInputs(t *testing.T) {
	for _, bad := range []string{"", "host", "http://reg.foo", "a.b/thing", "a.b?x", "127.0.0.1", "a.b:80", "a.b:443", "a.b:22", "a.b:0555", "[::1]:5555", "registry.example.org\n", "a.b:5000#", "a.b@foo"} {
		if validateSource(bad) {
			t.Fatal(bad)
		}
	}
	list, e := registries([]string{"hub.example.org", "192.168.1.8:5050"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = registries([]string{defaults[0]}); e == nil {
		t.Fatal("duplicate source")
	}
	ref := Request{Registry: "docker.io", Repository: "debian", Tag: "trixie"}
	if v, e := ref.reference(list); e != nil || v != "docker.io/library/debian:trixie" {
		t.Fatal(v, e)
	}
	for _, p := range []string{"a//b", "../home", "a:123", "a@sha256", "//repo", "-o", "a..b", "A", "a;pwd"} {
		ref.Repository = p
		if _, e = ref.reference(list); e == nil {
			t.Fatal(p)
		}
	}
	ref.Repository = "ok"
	ref.Digest = "sha256:" + strings.Repeat("d", 64)
	if v, e := ref.reference(list); e != nil || ref.source(v) != "docker.io/library/ok@"+ref.Digest {
		t.Fatal(v, e)
	}
	spec := Spec{Image: "sha256:" + strings.Repeat("0", 64), Name: "t", CPU: 1, Memory: 128, UID: 1000, Network: "none"}
	if e = spec.validate(nil); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Spec){
		func(v *Spec) { v.UID = 0 }, func(v *Spec) { v.Network = "host" },
		func(v *Spec) { v.Ports = []Port{{Guest: 8080, Host: 8000, Protocol: "tcp"}} },
		func(v *Spec) { v.Network = "bridge"; v.Ports = []Port{{Host: 8443, Guest: 1000, Protocol: "tcp"}} },
		func(v *Spec) { v.Env = []string{"DEBUG=off", "DEBUG=on"} },
		func(v *Spec) { v.Name = "../out" }, func(v *Spec) { v.Image = "alpine:latest" },
	} {
		v := spec
		mutate(&v)
		if v.validate([]int{8443}) == nil {
			t.Fatal(v)
		}
	}
	for _, mount := range []string{"/", "/a/../etc", "/proc", "/dev/sda", "./x", "/run/docker.sock", "//root", "/a/b/", "/.dockerinit"} {
		v := spec
		v.Mounts = []Mount{{Pool: "ocean", Name: "data", Target: mount}}
		if v.validate(nil) == nil {
			t.Fatal(mount)
		}
	}
	payload := createPayload(spec, "a", nil)
	h := payload["HostConfig"].(map[string]any)
	if payload["User"] != "1000:1000" || h["ReadonlyRootfs"] != true || h["NetworkMode"] != "none" || h["Privileged"] != nil || !slices.Equal(h["CapDrop"].([]string), []string{"ALL"}) {
		t.Fatal(h)
	}
}
func TestBoundedLogsAndOneTimeControl(t *testing.T) {
	if got, e := decodeLogs([]byte{1, 0, 0, 0, 0, 0, 0, 3, 97, 98, 99}); e != nil || got != "abc" {
		t.Fatal(got, e)
	}
	if _, e := decodeLogs([]byte{1, 0, 0, 0, 255, 255, 0, 1}); e == nil {
		t.Fatal("truncated log")
	}
	if _, e := decodeLogs([]byte("log")); e == nil {
		t.Fatal("plaintext log")
	}
	r := registry{Managed: []managed{{Spec: Spec{Name: "item"}, Marker: secure.Random(32), ID: secure.Random(32)}}}
	rec := r.Managed[0]
	if r.match(secure.Random(32), rec.Marker) >= 0 || r.match(rec.ID, "") >= 0 || r.match(rec.ID, rec.Marker) < 0 {
		t.Fatal("foreign container accepted")
	}
}
func TestVolumeGuard(t *testing.T) {
	h := Host{DB: t.TempDir()}
	v := volumeRecord{Volume: Volume{Pool: "ocean", Name: "test", UID: 1200}, Key: secure.Random(32), Registration: secure.Random(32), Inode: 1}
	r := registry{Volumes: []volumeRecord{v}}
	if e := h.save(&r); e != nil {
		t.Fatal(e)
	}
	if h.Dependency("ocean", false) != nil || h.Dependency("ocean", true) == nil || h.Dependency("ice", true) != nil {
		t.Fatal("detached volume")
	}
	r.Managed = []managed{{Spec: Spec{Image: "sha256:" + secure.Random(32), CPU: 2, Memory: 128, Name: "app", Network: "none", UID: 1200, Mounts: []Mount{{Pool: "ocean", Name: "test", Target: "/data"}}}, Marker: secure.Random(32)}}
	if e := h.save(&r); e != nil {
		t.Fatal(e)
	}
	if h.Dependency("ocean", false) == nil || h.Dependency("ice", true) != nil {
		t.Fatal("allocated volume")
	}
	if e := h.purge(&r, "ocean/test"); e == nil {
		t.Fatal("removed attached volume")
	}
}
func TestLibraryScopedRegistry(t *testing.T) {
	a := Host{DB: t.TempDir(), Library: secure.Random(32)}
	b := Host{DB: a.DB, Library: secure.Random(32)}
	if a.token(registry{}) == b.token(registry{}) {
		t.Fatal("revision shared across libraries")
	}
	a.Pools = map[string]string{"ocean": secure.Random(32)}
	before := a.token(registry{})
	a.Pools["ocean"] = secure.Random(32)
	if a.token(registry{}) == before {
		t.Fatal("volume selector accepted a replacement pool")
	}
	v := volumeRecord{Volume: Volume{Pool: "ocean", Name: "photos", UID: 1200}, Key: secure.Random(32), Registration: secure.Random(32), Inode: 1}
	if err := a.save(&registry{Volumes: []volumeRecord{v}}); err != nil {
		t.Fatal(err)
	}
	if rows, err := a.VolumeLocations(); err != nil || !slices.Equal(rows, []VolumeLocation{{"ocean", "photos", v.Registration}}) {
		t.Fatal("cannot resolve original registration", rows, err)
	}
	if s, err := b.Offline(); err != nil || len(s.Volumes) > 0 {
		t.Fatal("sibling library inherited volumes", err)
	}
	if a.Dependency("ocean", true) == nil || b.Dependency("ocean", true) != nil {
		t.Fatal("parked library lost dependency on external volume")
	}
}

func TestProxyPeerAndNoDirectFallback(t *testing.T) {
	// A real private Unix socket with kernel credentials, a failing proxy and
	// a name override. The request must terminate locally at the proxy.
	fail := make(chan struct{}, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "CONNECT" && r.Host == "9.9.9.9:443" && r.Header.Get("Proxy-Authorization") != "" {
			fail <- struct{}{}
		}
		http.Error(w, "stop", 403)
	}))
	defer proxy.Close()
	socket := filepath.Join(t.TempDir(), "reg.sock")
	h := &pullProxy{uid: os.Geteuid(), profile: netcfg.Profile{Proxy: proxy.URL, User: "u", Password: "p", Hosts: map[string][]string{"test.invalid": {"9.9.9.9"}}}, slots: make(chan struct{}, 2), fail: func(string) {}}
	server, ln, e := local.Listen(socket, -1, 0600, h)
	if e != nil {
		t.Fatal(e)
	}
	go server.Serve(ln)
	defer server.Close()
	c := local.Client(socket)
	defer c.CloseIdleConnections()
	for addr, want := range map[string]int{"127.0.0.1:443": 502, "test.invalid:80": 403, "test.invalid:443": 502} {
		req, _ := http.NewRequest("CONNECT", "http://"+addr, nil)
		res, e := c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatal(addr, res.StatusCode)
		}
	}
	if len(fail) != 1 {
		t.Fatal("missing authenticated connect")
	}
	var rec httptest.ResponseRecorder
	h.ServeHTTP(&rec, httptest.NewRequest("GET", "/request", nil))
	if rec.Code != 403 {
		t.Fatal("identity not checked")
	}
}
func TestArchiveNames(t *testing.T) {
	for _, f := range []string{"good", "../other", "duplicate", "other-tag", "link"} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		add := func(name string, b []byte, kind byte) {
			if e := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Typeflag: kind, Size: int64(len(b))}); e != nil {
				t.Fatal(e)
			}
			if _, e := tw.Write(b); e != nil {
				t.Fatal(e)
			}
		}
		tag := "registry.test/lab:1"
		if f == "other-tag" {
			tag = "other.example/dev:1"
		}
		data, _ := json.Marshal([]map[string]any{{"RepoTags": []string{tag}, "Layers": []string{"test.tar"}, "Config": "config.json"}})
		add("manifest.json", data, tar.TypeReg)
		add("config.json", nil, tar.TypeReg)
		add("test.tar", nil, tar.TypeReg)
		switch f {
		case "../other":
			add(f, nil, tar.TypeReg)
		case "duplicate":
			add("test.tar", nil, tar.TypeReg)
		case "link":
			add("link", nil, tar.TypeSymlink)
		}
		tw.Close()
		err := auditArchive(context.Background(), &buf, "registry.test/lab:1")
		if (err == nil) != (f == "good") {
			t.Fatal(f, err)
		}
	}
}

func TestContainerBootRequiresIdentityAndUnchangedLimits(t *testing.T) {
	h := Host{DB: t.TempDir(), Boot: secure.Random(32)}
	c := managed{ID: secure.Random(32), Marker: secure.Random(32), Spec: Spec{Image: "sha256:" + secure.Random(32), Name: "ready", CPU: 2, Memory: 256, UID: 1801, Network: "none"}}
	r := registry{Managed: []managed{c}}
	for _, boot := range []string{"", h.Boot, secure.Random(32)} {
		r.Managed[0].Boot = boot
		if err := h.save(&r); err != nil {
			t.Fatal(err)
		}
		pending, err := h.Pending()
		if err != nil || (len(pending) == 1) != (boot != "" && boot != h.Boot) {
			t.Fatal(pending, err)
		}
	}
	r.Managed[0].ID = ""
	if err := h.save(&r); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Pending(); err == nil {
		t.Fatal("empty ID accepted for automatic start")
	}
	var v engineConfig
	raw, err := json.Marshal(createPayload(c.Spec, c.Marker, nil))
	if err != nil || json.Unmarshal(raw, &v) != nil {
		t.Fatal(err)
	}
	v.ID = c.ID
	v.Config.Labels = map[string]string{label: c.Marker}
	v.Config.User = "1801:1801"
	if err := v.verify(c.ID, c, nil); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*engineConfig){
		func(q *engineConfig) { q.HostConfig.Memory = 0 }, func(q *engineConfig) { q.HostConfig.CapAdd = []string{"NET_ADMIN"} },
		func(q *engineConfig) { q.HostConfig.Privileged = true }, func(q *engineConfig) { q.Config.User = "0" },
		func(q *engineConfig) { q.HostConfig.RestartPolicy.Name = "always" }, func(q *engineConfig) { q.HostConfig.ReadonlyRootfs = false },
		func(q *engineConfig) { q.NetworkSettings.Networks = map[string]any{"bridge": nil} }, func(q *engineConfig) { q.HostConfig.PidsLimit = 512 },
		func(q *engineConfig) { q.ID = secure.Random(32) }, func(q *engineConfig) { q.Config.Labels = nil },
	} {
		next := v
		change(&next)
		if next.verify(c.ID, c, nil) == nil {
			t.Fatal("accepted out-of-band change")
		}
	}
}

func TestUsageSingleResponse(t *testing.T) {
	id := secure.Random(32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != version+"/containers/"+id+"/stats" || r.URL.Query().Get("stream") != "false" {
			t.Error("unexpected stats request")
		}
		io.WriteString(w, `{"id":"`+id+`","read":"2026-12-31T23:59:23Z","pids_stats":{"current":3},"memory_stats":{"usage":1024,"limit":65536},"networks":{"a":{"rx_bytes":304,"tx_bytes":725},"b":{"rx_bytes":208,"tx_bytes":815}},"cpu_stats":{"online_cpus":4,"system_cpu_usage":10000,"cpu_usage":{"total_usage":150}},"precpu_stats":{"system_cpu_usage":9000,"cpu_usage":{"total_usage":50}}}`)
	}))
	defer srv.Close()
	client := srv.Client()
	client.Transport = &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}
	defer client.CloseIdleConnections()
	got, err := (engine{client}).usage(t.Context(), id)
	if err != nil || !got.CPUKnown || got.CPU != 40 || got.Used != 1024 || got.Limit != 65536 || got.PIDs != 3 || got.Received != 512 || got.Sent != 1540 {
		t.Fatal(got, err)
	}
}

func TestEngineWaitIsBounded(t *testing.T) {
	var m Manager
	if err := m.enter(t.Context(), time.Second); err != nil {
		t.Fatal(err)
	}
	if err := m.enter(t.Context(), time.Millisecond); err == nil {
		t.Fatal("overlapping changes")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.enter(ctx, time.Second); err != context.Canceled {
		t.Fatal(err)
	}
	next := make(chan error, 1)
	go func() { next <- m.enter(t.Context(), time.Second) }()
	select {
	case <-next:
		t.Fatal("admitted before release")
	case <-time.After(20 * time.Millisecond):
	}
	m.leave()
	if err := <-next; err != nil {
		t.Fatal(err)
	}
	m.leave()
}

func TestSystemAllocationRefusesPullBeforeScheduling(t *testing.T) {
	db := t.TempDir()
	lock, err := appliance.LockAllocation(db)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	var q transfers
	if err = q.start(db, netcfg.Profile{}, Request{}, "unused", engine{}); !errors.Is(err, appliance.ErrAllocating) || len(q.list()) != 0 {
		t.Fatal("a competing pull was scheduled", err)
	}
}
