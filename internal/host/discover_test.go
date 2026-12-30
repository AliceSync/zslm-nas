package host

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestCandidateLayouts(t *testing.T) {
	no := false
	n := node{Name: "vda", Kind: "disk", Size: 4 << 30, Sector: 512, Serial: "A", RO: &no, RM: &no, FS: "ext4"}
	if n.disk().candidate != "single" {
		t.Fatal("whole ext4")
	}
	n.FS = "linux_raid_member"
	n.Children = []node{{Name: "md127", FS: "ext4"}}
	if n.disk().candidate != "md127" {
		t.Fatal("assembled MD")
	}
	for _, change := range []string{"partition", "root", "mapping", "unknown", "usb", "missing-id", "extra"} {
		d := n
		d.Children = []node{{Name: "md127", FS: "ext4"}}
		switch change {
		case "partition":
			d.PT = "gpt"
		case "root":
			d.Children[0].Mounts = []string{"/"}
		case "mapping":
			d.Children[0].Children = []node{{Name: "dm-0"}}
		case "unknown":
			d.RO = nil
		case "usb":
			d.Bus = "usb"
		case "missing-id":
			d.Serial = ""
		case "extra":
			d.Children = append(d.Children, node{Name: "md1"})
		}
		if d.disk().candidate != "" {
			t.Error("unsafe candidate", change)
		}
	}
	n.PT = "gpt"
	n.FS = ""
	n.Children = []node{{Name: "vda1", Kind: "part", FS: "zfs_member"}, {Name: "vda9", Kind: "part"}}
	if n.disk().candidate != "zfs" {
		t.Fatal("ZFS layout")
	}
	n.Children[1].FS = "ext4"
	if n.disk().candidate != "" {
		t.Fatal("additional filesystem")
	}
}
func TestOriginAndPoolTicket(t *testing.T) {
	a := Array{UUID: "12345678-aaaa-bbbb-cccc-111122223333", Level: "raid5", Disks: []string{"sda", "sdb", "sdc"}}
	good := "MD_LEVEL=raid5\nMD_DEVICES=3\nMD_METADATA=1.2\nMD_UUID=12345678:aaaabbbb:cccc1111:22223333\nMD_NAME=nas:gn_data\n"
	if !mdOrigin(good, a, "data") {
		t.Fatal("valid NAS not detected")
	}
	for _, bad := range []string{good + "MD_NAME=nas:gn_data\n", strings.Replace(good, "gn_", "", 1), strings.Replace(good, "=3", "=4", 1), strings.Replace(good, "aaaabbbb", "aaaacccc", 1)} {
		if mdOrigin(bad, a, "data") {
			t.Fatal("bad MD accepted")
		}
	}
	f := FoundPool{Volume: Volume{Name: "data", UUID: a.UUID, Disks: []Disk{{Name: "sda", Sequence: "4"}}}}
	token := foundToken("a", f)
	if token == "" || foundToken("b", f) == token {
		t.Fatal("owner binding")
	}
	f.Disks[0].Sequence = "5"
	if foundToken("a", f) == token {
		t.Fatal("changed device accepted")
	}
	f.Issue = "blocked"
	if foundToken("a", f) != "" {
		t.Fatal("blocked")
	}
	d := NewDemo(t.TempDir())
	v := d.volumes[0]
	now := time.Now()
	preview, e := d.removals.authorize(now, Request{Op: "delete-plan", Owner: "a", Name: v.Name}, v, v.Disks, "md0")
	if e != nil {
		t.Fatal(e)
	}
	if _, err := d.removals.authorize(now, Request{Op: "destroy", Owner: "a", Name: v.Name, Token: preview.Token, Confirm: preview.Phrase}, v, v.Disks, "md0"); err == nil {
		t.Fatal("escalated empty removal to destroy")
	}
}
func TestReleaseSampleBoundToMedia(t *testing.T) {
	m := Machine{db: t.TempDir()}
	d := Disk{Model: "X", Serial: "serial", Size: 2 << 30, Sector: 512}
	f, e := os.CreateTemp(m.db, "sparse")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = f.Truncate(d.Size); e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteAt([]byte("old metadata"), 0); e != nil {
		t.Fatal(e)
	}
	if sampleBlank(f, d.Size) == nil {
		t.Fatal("nonzero disk accepted as new")
	}
	sum, e := sampleDrive(f, d.Size, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = secure.Save(m.releaseFile(d), releasedDrive{driveID(d), sum}); e != nil {
		t.Fatal(e)
	}
	if got, ok := m.releaseProof(d); !ok || got != sum {
		t.Fatal("valid proof")
	}
	other := d
	other.Serial = "unrelated"
	if _, ok := m.releaseProof(other); ok {
		t.Fatal("different medium")
	}
	if _, e = f.WriteAt([]byte("!"), d.Size-1); e != nil {
		t.Fatal(e)
	}
	if got, e := sampleDrive(f, d.Size, false); e != nil || got == sum {
		t.Fatal("changed disk content")
	}
	if e = m.consumeReleases([]Disk{d}); e != nil {
		t.Fatal(e)
	}
	if _, ok := m.releaseProof(d); ok {
		t.Fatal("reused proof")
	}
}

func TestAdoptionRollbackRequiresSamePool(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, actual := range []string{"", "unverified", "500", "501"} {
		r := &recorder{data: actual}
		m := Machine{r: r}
		err := m.exportImported(ctx, Volume{Name: "data", UUID: "501"})
		if actual != "501" {
			if err == nil || len(r.calls) != 1 {
				t.Fatal("different GUID", actual, r.calls)
			}
			continue
		}
		if err != nil || len(r.calls) != 2 || !slices.Equal(r.calls[1], []string{zpool, "export", "zslm_data"}) {
			t.Fatal("rollback", err, r.calls)
		}
	}
}
