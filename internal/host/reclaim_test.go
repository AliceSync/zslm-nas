package host

import (
	"slices"
	"testing"
	"time"
)

func TestOfflineMemberReclaim(t *testing.T) {
	d := NewDemo(t.TempDir())
	v := d.volumes[0]
	v.Mounted = false
	v.Stage = "offline"
	r := Request{Name: v.Name, Disks: []string{"sdb"}, Owner: "session", Op: "reclaim-plan"}
	inv := slices.Clone(d.disks)
	inv[0].reclaimKind = "md0"
	inv[1].reclaimKind = "md0"
	a := d.arrays[0]
	_, ds, md, err := reclaimSet(r, []Volume{v}, inv, []Array{a})
	if err != nil || len(ds) != 1 || ds[0].Name != "sdb" || md == nil {
		t.Fatal(err)
	}
	var rm removals
	now := time.Now()
	p, e := rm.authorize(now, r, v, ds, "sample")
	if e != nil || p == nil {
		t.Fatal(e)
	}
	r.Op, r.Token, r.Confirm = "reclaim", p.Token, p.Phrase
	if _, e = rm.authorize(now, r, v, ds, "new"); e == nil {
		t.Fatal("changed sample accepted")
	}
	if _, e = rm.authorize(now, r, v, ds, "sample"); e == nil {
		t.Fatal("replay accepted")
	}
	for _, change := range []string{"online", "active", "swap", "serial", "duplicate", "missing", "mounted", "zfsUnknown", "other", "busy", "foreign", "raw"} {
		req, vol, disk, arr := r, v, slices.Clone(inv), a
		switch change {
		case "online":
			vol.Mounted = true
		case "active":
			vol.Active = true
		case "swap":
			disk[1].Sequence = ""
		case "serial":
			disk[1].Serial = "new"
		case "duplicate":
			disk[4].Serial = disk[1].Serial
		case "missing":
			req.Disks = []string{"sdz"}
		case "mounted":
			disk[1].Mounts = []string{"/"}
		case "zfsUnknown":
			disk[1].reclaimKind = "missing-label"
		case "other":
			req.Disks = []string{"sdc"}
			disk[2].reclaimKind = "whole"
		case "busy":
			arr.Sync = "check"
		case "foreign":
			arr.Disks = []string{"sdb", "sdc"}
		case "raw":
			req.Name = ""
		}
		if _, _, _, e := reclaimSet(req, []Volume{vol}, disk, []Array{arr}); e == nil {
			t.Fatal(change)
		}
	}
	inv[1].reclaimKind = "whole"
	inv[1].FSType = ""
	if _, ds, md, e := reclaimSet(r, []Volume{v}, inv[1:], nil); e != nil || len(ds) != 1 || md != nil {
		t.Fatal("missing member and damaged label", e)
	}
}
func TestReclaimPartitionRefusal(t *testing.T) {
	no := false
	n := node{Name: "sdd", Kind: "disk", Serial: "old", Size: 2 << 30, Sector: 512, RO: &no, RM: &no}
	if n.disk().reclaimKind != "whole" {
		t.Fatal(n)
	}
	n.PT = "gpt"
	n.Children = []node{{Kind: "part", Name: "sdd1", FS: "vfat"}, {Kind: "part", Name: "sdd9", FS: ""}}
	if n.disk().reclaimKind != "" {
		t.Fatal("unexpected GPT")
	}
	n.Children[0].FS = "zfs_member"
	if n.disk().reclaimKind != "zfs" {
		t.Fatal("unmounted ZFS refused")
	}
	n.Children[0].Mounts = []string{"/boot"}
	if n.disk().reclaimKind != "" {
		t.Fatal("mounted partition offered")
	}
}
