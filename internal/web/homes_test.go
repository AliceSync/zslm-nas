package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/host"
)

func TestFreshInstallNoPoolAndAggregateListing(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "mnt")
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := New(Config{Dir: dir, Volumes: base, Host: host.NewDemo(base)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	b := makeBrowser(t, ts)
	b.csrf = parse(t, b.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))["csrf"].(string)
	page := func(q string) homeListing {
		t.Helper()
		var p homeListing
		if err := json.Unmarshal(b.call(200, "GET", "/api/homes"+q, nil), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := page(""); len(p.Homes) != 0 || len(p.Items) != 0 || s.store.Snapshot().HomePool != "" {
		t.Fatal("fresh web has an implicit pool")
	}
	if list, e := os.ReadDir(base); e != nil || len(list) != 0 {
		t.Fatal("setup wrote to system storage", list, e)
	}
	for _, pool := range []string{"bay", "sea"} {
		if e := os.MkdirAll(filepath.Join(base, pool, "data"), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.files.RefreshHomes(); e != nil {
		t.Fatal(e)
	}
	b.call(200, "PUT", "/api/files?view=personal&path=/bay/user/tester/shared", "alpha")
	b.call(200, "POST", "/api/files?view=personal", map[string]string{"action": "copy", "path": "/bay/user/tester/shared", "to": "/sea/user/tester/shared"})
	b.call(403, "PUT", "/api/files?view=personal&path=/bay/system/file", "no")
	for _, q := range []string{"", "?q=ShArEd"} {
		p := page(q)
		if len(p.Items) != 2 || len(p.Homes) != 2 || p.Items[0].Name != "shared" || p.Items[0].Path == p.Items[1].Path {
			t.Fatal(q, p)
		}
	}
	for i := 0; i < 599; i++ {
		if e = os.WriteFile(filepath.Join(base, "bay/data/user/tester", fmt.Sprint(i)), nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	first := page("")
	if len(first.Items) != 600 || first.Next == "" {
		t.Fatal("did not paginate across pool boundary")
	}
	next := "?cursor=" + url.QueryEscape(first.Next)
	if p := page(next); len(p.Items) != 1 || p.Items[0].Path != "/sea/user/tester/shared" || p.Next != "" {
		t.Fatal(p)
	}
	b.call(200, "PUT", "/api/files?view=personal&path=/sea/user/tester/new", "fresh")
	b.call(409, "GET", "/api/homes"+next, nil)
}

type publishingHost struct {
	host.API
	volumes []host.Volume
}

func (h publishingHost) Do(ctx context.Context, q host.Request) (host.Reply, error) {
	if q.Op == "inventory" || q.Op == "monitor" {
		return host.Reply{Volumes: h.volumes}, nil
	}
	return h.API.Do(ctx, q)
}

func TestReadyArrayHasHomesBeforeInventoryReturns(t *testing.T) {
	for _, op := range []string{"inventory", "monitor"} {
		t.Run(op, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "mnt")
			if err := os.Mkdir(base, 0700); err != nil {
				t.Fatal(err)
			}
			ready := host.Volume{Name: "mirror", Level: "1", UUID: "array", FSID: "first", Active: true, Mounted: true, Stage: "ready"}
			missing := host.Volume{Name: "offline", Level: "1", UUID: "other", FSID: "second", Active: true, Mounted: true, Stage: "ready"}
			h := publishingHost{host.NewDemo(base), []host.Volume{ready, missing}}
			s, err := New(Config{Dir: dir, Volumes: base, Host: h, VolumeIdentity: func(name string, _ *os.File) (string, error) {
				if name == ready.Name {
					return ready.RegistrationID(), nil
				}
				return "", os.ErrNotExist
			}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			ts := httptest.NewTLSServer(s)
			t.Cleanup(ts.Close)
			b := makeBrowser(t, ts)
			b.csrf = parse(t, b.call(200, "POST", "/api/setup", credential{User: "tester", Password: testPW}))["csrf"].(string)
			// The host publishes a resynchronized array between two background sweeps.
			for _, v := range h.volumes {
				if err := os.MkdirAll(filepath.Join(base, v.Name, "data"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			poll := func() {
				t.Helper()
				var reply host.Reply
				if err := json.Unmarshal(b.call(200, "GET", "/api/host?op="+op, nil), &reply); err != nil {
					t.Fatal(err)
				}
				if len(reply.Volumes) != 2 || !reply.Volumes[0].Mounted || reply.Volumes[1].Mounted || reply.Volumes[1].IdentityIssue == "" {
					t.Fatalf("bad readiness: %+v", reply.Volumes)
				}
				if !h.volumes[1].Mounted {
					t.Fatal("modified agent response in place")
				}
			}
			poll()
			b.call(200, "PUT", "/api/files?path=/mirror/keep.txt", "alive")
			b.call(200, "PUT", "/api/files?view=personal&path=/mirror/user/tester/new.txt", "mine")
			if _, err := os.Stat(filepath.Join(base, missing.Name, "data", "user")); !os.IsNotExist(err) {
				t.Fatal("created homes without a verified marker", err)
			}
			rev := s.store.Snapshot().Revision
			poll()
			if s.store.Snapshot().Revision != rev {
				t.Fatal("a repeated observation rewrote policy")
			}
		})
	}
}
