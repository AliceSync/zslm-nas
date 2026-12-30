//go:build disklab

package host

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Destructive only on four disposable, non-persistent QEMU devices. Run
// with scripts/qemu-builder.sh --disk-test. No target parameters exist.
func TestIsolatedDrives(t *testing.T) {
	if os.Geteuid() != 0 || os.Getppid() != 1 || !slices.Contains(strings.Fields(field("/proc/cmdline")), "zslmnas_disk_lab=1") || field("/sys/class/dmi/id/sys_vendor") != "QEMU" || os.Args[0] != "/storage-test" {
		t.Fatal("private initramfs required")
	}
	ctx := t.Context()
	m := NewMachine(1001, 1001)
	expected := []string{"vda", "vdb", "vdc", "vdd"}
	raw, e := readDisks(ctx, m.r)
	if e != nil || len(raw) != 4 || len(readArrays()) != 0 {
		t.Fatal(e, raw)
	}
	for i, d := range raw {
		if d.Name != expected[i] || d.Size != 1<<30 || d.Serial != fmt.Sprintf("ZSLM-DISPOSABLE-%d", i+1) || d.Blocked != "" {
			t.Fatal("unexpected physical drive", d)
		}
	}
	const owner = "isolated"
	execute := func(t *testing.T, req Request) Reply {
		t.Helper()
		req.Owner = owner
		out, err := m.Do(ctx, req)
		if err != nil {
			disks, _ := readDisks(ctx, m.r)
			t.Fatalf("%s %s %s: %v\n%+v\n%+v\n%s", req.Op, req.Name, req.Level, err, disks, readArrays(), field("/proc/mdstat"))
		}
		return out
	}
	cases := []struct {
		level string
		n     int
	}{{"single", 1}, {"0", 3}, {"1", 3}, {"10", 3}, {"5", 3}, {"4", 3}, {"10", 2}, {"6", 4}, {"1", 2}}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s-%d", tc.level, tc.n), func(t *testing.T) {
			call := func(req Request) Reply { t.Helper(); return execute(t, req) }
			ds := expected[:tc.n]
			name := "test" + tc.level
			p := call(Request{Op: "plan", Name: name, Level: tc.level, Disks: ds}).Plan
			if _, e = m.Do(ctx, Request{Op: "commit", Owner: owner, Token: p.Token, Confirm: p.Phrase}); e != nil {
				t.Fatalf("commit %v: %v; %s", tc, e, field("/proc/mdstat"))
			}
			limit := time.Now().Add(7 * time.Minute)
			for {
				m.inspectStorage(ctx)
				vs, e := m.records()
				if e != nil || len(vs) != 1 {
					t.Fatal(e, vs)
				}
				if vs[0].Mounted {
					break
				}
				if vs[0].IdentityIssue != "" || vs[0].Protection != "" || time.Now().After(limit) {
					t.Fatal(vs, readArrays(), field("/proc/mdstat"))
				}
				time.Sleep(2 * time.Second)
			}
			data := m.volumes + "/" + name + "/data/test"
			if e := os.WriteFile(data, []byte("unchanged"), 0600); e != nil {
				t.Fatal(e)
			}
			if tc.level == "single" {
				f, e := os.Open(data)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = m.Do(ctx, Request{Op: "unmount", Name: name}); e == nil {
					t.Fatal("busy mount detached")
				}
				if field(data) != "unchanged" {
					t.Fatal("lost mounted data")
				}
				f.Close()
			}
			stamp := call(Request{Op: "unmount-check", Name: name}).Text
			if stamp == "" {
				t.Fatal("no disk tag")
			}
			call(Request{Op: "unmount", Name: name, Token: stamp})
			if tc.level == "1" || tc.level == "single" {
				call(Request{Op: "mount", Name: name})
				if field(data) != "unchanged" {
					t.Fatal("bad remount")
				}
				call(Request{Op: "unmount", Name: name})
			}
			if tc.level == "single" {
				// Simulate damage to a recorded drive's sole ext4 superblock.
				if _, e := m.r.run(context.Background(), 10*time.Second, nil, wipefs, "--lock=yes", "--all", "--types", "ext4", "/dev/vda"); e != nil {
					t.Fatal(e)
				}
				if _, e = m.Do(ctx, Request{Op: "mount", Name: name}); e == nil {
					t.Fatal("damaged ext4 mounted")
				}
			}
			req := Request{Op: "reclaim-plan", Name: name, Disks: ds}
			p = call(req).Plan
			t.Logf("preview %s %+v", name, p.Disks[0])
			req.Op, req.Token, req.Confirm = "reclaim", p.Token, p.Phrase
			call(req)
			inv := call(Request{Op: "inventory"})
			if len(inv.Volumes) != 0 || len(inv.Arrays) != 0 {
				t.Fatal(inv.Volumes, inv.Arrays)
			}
			for _, d := range inv.Disks {
				if slices.Contains(ds, d.Name) && (!d.Reusable || d.Blocked != "") {
					t.Fatal(d)
				}
			}
			t.Log("verified", tc.level, tc.n, "drives and offline reuse")
		})
		if t.Failed() {
			return
		}
	}
}
