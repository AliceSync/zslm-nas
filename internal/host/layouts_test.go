package host

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestLayoutsMatchDiskPlan(t *testing.T) {
	f := Features{Single: true, RAID: true, ZFS: true}
	disks := make([]Disk, 16)
	for i := range disks {
		disks[i] = Disk{Name: "sd" + string(rune('a'+i)), Serial: fmt.Sprintf("disk-%d", i), Sector: 4096, Size: 1 << 40, Device: fmt.Sprintf("8:%d", 16*i), Sequence: fmt.Sprint(i + 1)}
	}
	for n, layouts := range availableLayouts(&f, 17) {
		req := Request{Name: "archive"}
		for i := 0; i < n; i++ {
			req.Disks = append(req.Disks, disks[i].Name)
		}
		for _, layout := range layouts {
			req.Level = layout.Level
			_, cap, e := selectDisks(req, disks)
			if e != nil || cap != int64(layout.Data*2)<<39 {
				t.Fatal(n, layout, e)
			}
		}
	}
	modes := availableLayouts(&f, 16)
	if len(modes[1]) != 2 || len(modes[2]) != 6 || len(modes[3]) != 9 || len(modes[4]) != 11 || len(modes[5]) != 11 || len(modes[16]) != 11 || dataDisks("5", 17) != 0 {
		t.Fatal(modes)
	}
	f.ZFSBlocked = true
	if l := availableLayouts(&f, 2); len(l[2]) != 3 || l[2][0].Level != "1" {
		t.Fatal(l)
	}
}

func TestStripeWithoutRedundancyAttributes(t *testing.T) {
	a := Array{Level: "raid0", Disks: []string{"vda", "vdb"}, Size: 2048, Degraded: -1, State: "clean"}
	for _, tc := range []struct{ level, count, state string }{{"raid1", "2", "clean"}, {"raid0", "", "clean"}, {"raid0", "3", "active"}, {"raid0", "2", "inactive"}} {
		b := a
		b.Level, b.State = tc.level, tc.state
		normalizeStripe(&b, tc.count)
		if b.Degraded != -1 || b.Sync != "" {
			t.Fatal(tc)
		}
	}
	normalizeStripe(&a, "2")
	if a.Sync != "idle" || a.Degraded != 0 || !slices.Contains(arguments(Plan{Level: "10"}), "--layout=n2") {
		t.Fatal(a)
	}
}

func TestZFSLayoutTopology(t *testing.T) {
	disks := NewDemo(t.TempDir()).disks[2:6]
	for _, tc := range []struct {
		level string
		n     int
		group string
	}{
		{"zfs-mirror", 3, "mirror"}, {"zfs-stripe", 3, ""}, {"zfs-raidz1", 2, "raidz1"}, {"zfs-raidz2", 3, "raidz2"}, {"zfs-raidz3", 4, "raidz3"},
	} {
		v := Volume{Name: "bay", Level: tc.level, Disks: disks[:tc.n]}
		args, err := zfsArgs(v)
		if err != nil || slices.Contains(args, "stripe") || tc.group != "" && !slices.Contains(args, tc.group) {
			t.Fatal(tc, args, err)
		}
		sample := statusSample
		if tc.group == "" {
			sample = strings.Replace(sample, "          mirror-0     ONLINE       0     0     0\n", "", 1)
		} else {
			sample = strings.Replace(sample, "mirror-0", tc.group+"-0", 1)
		}
		for i := 2; i < tc.n; i++ {
			sample = strings.Replace(sample, "\nerrors:", "  /dev/"+disks[i].Name+"1 ONLINE 0 0 0\n\nerrors:", 1)
		}
		if _, ok := zfsStatus(sample, v, v.Disks); !ok {
			t.Fatal(tc, sample)
		}
		v.Level = "zfs"
		if _, ok := zfsStatus(sample, v, v.Disks); ok {
			t.Fatal("accepted multi-disk pool as single")
		}
	}
}

func TestDetachMountReferences(t *testing.T) {
	const m = "36 20 8:16 / /srv/demo rw,nodev,nosuid,noexec - ext4 /dev/sdb rw\n"
	if !exclusiveMount(m, "/srv/demo") {
		t.Fatal("single mount rejected")
	}
	for _, raw := range []string{"", m + m, m + "88 20 8:16 /data /other rw - ext4 /dev/sdb rw", m + "88 20 8:32 / /srv/demo/child rw - ext4 /dev/sdc rw"} {
		if exclusiveMount(raw, "/srv/demo") {
			t.Fatal(raw)
		}
	}
}
