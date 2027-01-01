package host

import (
	"strconv"
	"testing"
)

const reservedID = "12345678-9abc-4123-8123-123456789abc"

func installerDisk(name string) (node, Disk) {
	ro := false
	n := node{Name: name, Kind: "disk", Size: 48 << 30, Sector: 512, Device: "259:0", RO: &ro, RM: &ro, PT: "gpt"}
	if name == "nvme0n1" || name == "mmcblk0" {
		name += "p"
	}
	for i := 1; i <= 4; i++ {
		k := strconv.Itoa(i)
		n.Children = append(n.Children, node{Kind: "part", Name: name + k, Device: "259:" + k, RO: &ro, PT: "gpt"})
	}
	sys, data := &n.Children[2], &n.Children[3]
	sys.FS, sys.Mounts, sys.Size = "ext4", []string{"/"}, 32<<30
	data.PartitionID, data.PartitionName, data.Size = reservedID, "ZSLMNAS_DATA", 15<<30
	parent := n.disk()
	parent.Sequence = "42"
	return n, parent
}
func TestInstallerPartitionBelongsToLiveSystem(t *testing.T) {
	for _, parent := range []string{"sda", "vda", "nvme0n1", "mmcblk0"} {
		n, p := installerDisk(parent)
		d, ok := partitionCandidate(n, p, reservedID, "259:3")
		if !ok || d.Name != n.Children[3].Name || d.Blocked != "" || !dataDevice(d) || !validIdentity(d) || p.Blocked == "" {
			t.Fatal(parent, d)
		}
		if _, _, e := selectDisks(Request{Name: "userpool", Level: "single", Disks: []string{d.Name}}, []Disk{p, d}); e != nil {
			t.Fatal(e)
		}
		for _, level := range []string{"zfs", "1", "0", "zfs-mirror"} {
			req := Request{Name: "other", Level: level, Disks: []string{d.Name}}
			if level != "zfs" {
				req.Disks = append(req.Disks, "sdb")
			}
			other := Disk{Name: "sdb", Size: d.Size, Device: "8:16", Sequence: "3", Sector: 512, Serial: "TEST"}
			if _, _, e := selectDisks(req, []Disk{d, p, other}); e == nil {
				t.Fatal("allowed array or ZFS", level)
			}
		}
		if _, state := resolveMember(d, []Disk{{Name: "sdc", Device: "8:32", Serial: d.Serial, Sector: d.Sector, Size: d.Size, Sequence: "1"}}); state == "matched" {
			t.Fatal("partition mapped to disk")
		}
		n.Children[3].FS = "ext4"
		if d, ok = partitionCandidate(n, p, reservedID, "259:3"); !ok || d.Blocked == "" || d.candidate != "single" || d.reclaimKind != "whole" {
			t.Fatal(d)
		}
		n.Children[3].Mounts = []string{"/srv/zslm-nas/test"}
		if d, ok = partitionCandidate(n, p, reservedID, "259:3"); !ok || d.candidate != "" || d.reclaimKind != "" || d.Blocked == "" {
			t.Fatal(d)
		}
	}
	for i, change := range []func(*node){
		func(n *node) { n.Children[3].Name = "sdb4" },
		func(n *node) { n.Children[2].Name = "sdb3" },
		func(n *node) { n.Children[2].Mounts = []string{"/tmp"} },
		func(n *node) { n.Children[2].PartitionID = reservedID },
		func(n *node) { n.Children[2].FS = "btrfs" },
		func(n *node) { n.Children[3].FS = "crypto_LUKS" },
		func(n *node) { n.Children[3].PartitionID = "" },
		func(n *node) { n.Children[3].PartitionName = "Zslmnas_DATA" },
		func(n *node) { n.Children[3].Device = "259:1" },
		func(n *node) { n.Children[3].RO = nil },
		func(n *node) { n.Children[3].Size = (1 << 30) - 1 },
		func(n *node) { n.Children[3].Children = []node{{Kind: "raid1"}} },
		func(n *node) { n.Children = append(n.Children, node{}) },
		func(n *node) { n.Bus = "usb" },
		func(n *node) { n.PT = "dos" },
	} {
		n, p := installerDisk("sda")
		change(&n)
		if _, ok := partitionCandidate(n, p, reservedID, "259:3"); ok {
			t.Errorf("invalid partition test %d", i)
		}
	}
}
