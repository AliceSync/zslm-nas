package host

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestHardwareRulesAndDiskIdentity(t *testing.T) {
	v := sampleGuest()
	input := v
	input.UUID = newID()
	input.Disks = []VMDisk{{Size: 32, Pool: "lake"}}
	input.SHA256 = "client data must not set the measured digest"
	initial, slots, e := (VM{Engine: "qemu"}).configure(input, true)
	if e != nil || !slices.Equal(slots, []int{1}) || initial.UUID == input.UUID || initial.Revision != 1 || initial.SHA256 != "" || !initial.ISO {
		t.Fatal(initial, e)
	}
	input = v
	input.Disks = append(slices.Clone(v.Disks), VMDisk{Size: 8, Pool: "ocean", Format: "qcow2", Bus: "scsi"})
	input.Network = true
	input.Balloon = true
	input.RNG = true
	input.NIC = "e1000e"
	input.Video = "virtio"
	input.SHA256 = strings.Repeat("c", 64)
	next, slots, e := v.configure(input, false)
	if e != nil || !slices.Equal(slots, []int{2}) || next.SHA256 != v.SHA256 || len(v.Disks) != 1 || next.Revision != 2 {
		t.Fatal(next, e)
	}
	next.Disks[1].FSID = "fs1"
	for label, change := range map[string]func(*VM){
		"path":               func(in *VM) { in.Disks[1].Pool = "../root" },
		"rename":             func(in *VM) { in.Name = "new" },
		"wrong id":           func(in *VM) { in.UUID = newID() },
		"size":               func(in *VM) { in.Disks[0].Size++ },
		"capacity":           func(in *VM) { in.Disks = append(in.Disks, VMDisk{Size: 4097}) },
		"pool":               func(in *VM) { in.Disks[1].Pool = "local" },
		"changed filesystem": func(in *VM) { in.Disks[1].FSID = "other" },
		"fake identity":      func(in *VM) { in.Disks = append(in.Disks, VMDisk{Size: 4, FSID: "fake"}) },
		"slot":               func(in *VM) { in.Disks[1].Slot = 1 },
		"detach boot":        func(in *VM) { in.Disks[0].Detached = true },
		"removed":            func(in *VM) { in.Disks = in.Disks[1:] },
		"nic":                func(in *VM) { in.NIC = "bridge" },
		"cpu":                func(in *VM) { in.CPUModel = "host-model" },
		"bad xml":            func(in *VM) { in.Disks[1].Bus = `foo"/><source file="/etc/shadow` },
		"format":             func(in *VM) { in.Disks[1].Format = "raw" },
		"cache":              func(in *VM) { in.Disks[1].Cache = "unsafe" },
		"sata ports": func(in *VM) {
			for range 6 {
				in.Disks = append(in.Disks, VMDisk{Size: 1, Bus: "sata"})
			}
		},
		"old revision": func(in *VM) { in.Revision-- },
	} {
		t.Run(label, func(t *testing.T) {
			invalid := next
			invalid.Disks = slices.Clone(next.Disks)
			change(&invalid)
			if _, _, e := next.configure(invalid, false); e == nil {
				t.Fatal("unsafe edit accepted")
			}
		})
	}
	req := Request{Slot: 2, Confirm: "DELETE testvm/2", Token: v.UUID, Revision: 2}
	if _, _, e = next.dropDisk(req); e == nil {
		t.Fatal("deleted attached disk")
	}
	next.Disks[1].Detached = true
	if guestUses(next, "ocean") == nil {
		t.Fatal("released detached disk")
	}
	after, d, e := next.dropDisk(req)
	if e != nil || d.FSID != "fs1" || guestUses(after, "ocean") != nil || len(after.Disks) != 1 || next.Disks[1].Slot != 2 {
		t.Fatal(d, e)
	}
	if _, _, e = after.dropDisk(req); e == nil {
		t.Fatal("stale delete")
	}
}

func TestGuestXMLValidation(t *testing.T) {
	v := sampleGuest()
	v.Disks = append(v.Disks, VMDisk{Slot: 2, Size: 1, Format: "qcow2", Bus: "scsi", Cache: "none", Pool: "data"})
	xml, e := domainXML(v, "/images/a&b", "/vol")
	if e != nil || verifySources(v, xml, "/images/a&b", "/vol") != nil {
		t.Fatal(e, xml)
	}
	linked := v
	linked.Network = true
	withNet, err := domainXML(linked, "/images/a&b", "/vol")
	if err != nil || verifySources(linked, withNet, "/images/a&b", "/vol") != nil || verifySources(linked, xml, "/images/a&b", "/vol") == nil {
		t.Fatal("network presence", err)
	}
	for _, old := range []string{`network="default"`, guestMAC(v.UUID), `type="virtio"`} {
		if verifySources(linked, strings.ReplaceAll(withNet, old, "external"), "/images/a&b", "/vol") == nil {
			t.Fatal("network edit accepted", old)
		}
	}
	for _, bad := range []string{
		withNet,
		strings.Replace(xml, "/vol/", "/other/", 1), strings.Replace(xml, "disk-02.qcow2", "disk-03.qcow2", 1),
		strings.Replace(xml, "<backingStore/>", `<backingStore type="file"/>`, 1),
		strings.Replace(xml, `bus="virtio"`, `bus="sata"`, 1), strings.Replace(xml, "boot.iso", "bad", 1),
		strings.Replace(xml, `type="qcow2"`, `type="raw"`, 1), strings.Replace(xml, v.UUID, newID(), 1),
	} {
		if verifySources(v, bad, "/images/a&b", "/vol") == nil {
			t.Fatal("modified definition accepted", bad)
		}
	}
}

type editRunner struct {
	fail int
	docs []string
}

func (r *editRunner) run(_ context.Context, _ time.Duration, _ io.Reader, cmd string, args ...string) ([]byte, error) {
	if cmd != virsh || len(args) != 5 || args[2] != "define" || args[4] != "--validate" {
		return nil, errors.New("unexpected call")
	}
	b, e := os.ReadFile(args[3])
	if e != nil {
		return nil, e
	}
	r.docs = append(r.docs, string(b))
	if len(r.docs) <= r.fail {
		return nil, errors.New("simulated define failure")
	}
	return nil, nil
}

func TestHardwareEditCommitAndRollback(t *testing.T) {
	for fail := range 3 {
		r := &editRunner{fail: fail}
		m := &Machine{db: t.TempDir(), r: r, volumes: t.TempDir()}
		v := sampleGuest()
		if e := secure.Save(m.vmRecord(v.Name), v); e != nil {
			t.Fatal(e)
		}
		next := v
		next.CPUs = 8
		next.Revision++
		name := filepath.Join(m.volumes, "new.raw")
		if e := os.WriteFile(name, []byte("new file"), 0600); e != nil {
			t.Fatal(e)
		}
		plan := &imagePlan{files: []string{name}}
		e := m.commitGuestEdit(v, next, plan)
		plan.rollback()
		_, disk := os.Stat(name)
		var stored VM
		if probe := secure.Load(m.vmRecord(v.Name), &stored); probe != nil {
			t.Fatal(probe)
		}
		if fail == 0 {
			if e != nil || disk != nil || len(r.docs) != 1 || !reflect.DeepEqual(stored, next) {
				t.Fatal(e, disk, stored)
			}
		} else if e == nil || len(r.docs) != 2 || !strings.Contains(r.docs[0], "<vcpu>8") || !strings.Contains(r.docs[1], "<vcpu>2") ||
			!reflect.DeepEqual(stored, v) || os.IsNotExist(disk) != (fail == 1) {
			t.Fatal(fail, e, disk, stored)
		}
	}
}

func TestRejectQCOWBackingAndForeignImageDirectory(t *testing.T) {
	path := t.TempDir()
	root, e := os.OpenRoot(path)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	b := make([]byte, 104)
	binary.BigEndian.PutUint32(b, 0x514649fb)
	binary.BigEndian.PutUint32(b[4:], 3)
	binary.BigEndian.PutUint64(b[24:], 1<<30)
	check := func(want bool) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(path, "data"), b, 0600); e != nil {
			t.Fatal(e)
		}
		if checkQCOW2(root, "data", 1<<30) != want {
			t.Fatal("header check", want)
		}
	}
	check(true)
	for _, i := range []int{0, 7, 15, 19, 31, 35, 79} {
		b[i] ^= 4
		check(false)
		b[i] ^= 4
	}
	if e := os.Chmod(path, 0700); e != nil {
		t.Fatal(e)
	}
	p := &imagePlan{}
	if p.mkdir(path, 1, false) == nil {
		t.Fatal("reused preexisting foreign directory")
	}
	if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0700 {
		t.Fatal("unexpected mode change", e)
	}
}

func TestAdvancedVMDevices(t *testing.T) {
	v := sampleGuest()
	v.Firmware = "uefi"
	v.Disks[0].Image = "发行版/主盘"
	v.Disks = append(v.Disks, VMDisk{Slot: 2, Size: 4, Pool: "lake", Format: "qcow2", Image: "发行版/数据/资料 02", Bus: "scsi", Cache: "none", IO: "native", LimitMiB: 30, Discard: true})
	v.Clock, v.Boot, v.USB, v.Sockets, v.Threads = "localtime", "cdrom", "qemu-xhci", 1, 2
	v.Serial, v.Agent = true, true
	doc, e := domainXML(v, "/managed/vm", "/srv")
	if e != nil || verifySources(v, doc, "/managed/vm", "/srv") != nil {
		t.Fatal(doc, e)
	}
	for _, expect := range []string{`io="native"`, `discard="unmap"`, "31457280", `<boot dev="cdrom"/><boot dev="hd"/>`, `cores="1" threads="2"`, "/managed/vm/发行版/数据/资料 02.qcow2", "qemu-xhci", "guest_agent.0", "<serial type=", uefiCode, uefiTemplate, v.nvram()} {
		if !strings.Contains(doc, expect) {
			t.Fatalf("%s missing in %s", expect, doc)
		}
	}
	for _, bad := range []string{v.nvram(), uefiCode, uefiTemplate, "/managed/vm/发行版/数据/资料 02.qcow2"} {
		if verifySources(v, strings.Replace(doc, bad, "/tmp/other", 1), "/managed/vm", "/srv") == nil {
			t.Fatal("external source accepted", bad)
		}
	}
	for _, p := range []string{"a/b/c/d/e/f", "/etc/shadow", "../x", "x/..", "/abs", "aa//bb", "back/", "/", "a/ b", "a\\b", "a:", "|", "a\tb", "x.raw", "管理\u202e", strings.Repeat("x", 81)} {
		if validImage(p) {
			t.Error("unsafe disk path", p)
		}
	}
	for _, mutate := range []func(*VM){
		func(g *VM) { g.Threads = 4 },
		func(g *VM) { g.Sockets = 3 },
		func(g *VM) { g.CPUs = 3 },
		func(g *VM) { g.Clock = "other" },
		func(g *VM) { g.Boot = "network" },
		func(g *VM) { g.Tablet = true; g.USB = "none" },
		func(g *VM) { g.Disks[1].IO = "command" },
		func(g *VM) { g.Disks[1].LimitMiB = -1 },
		func(g *VM) { g.Disks[1].Cache = "writeback" },
		func(g *VM) { g.Disks[0].ReadOnly = true },
		func(g *VM) { g.Disks[1].ReadOnly = true },
		func(g *VM) { g.Disks[0].Discard = true },
		func(g *VM) { g.Disks[1].Image = g.Disks[0].Image; g.Disks[0].Format = "qcow2" },
	} {
		other := v
		other.Disks = slices.Clone(v.Disks)
		mutate(&other)
		if _, e := domainXML(other, "/managed/vm", "/srv"); e == nil {
			t.Error("invalid config accepted", other)
		}
	}
	for _, repath := range []bool{true, false} {
		other := v
		other.Disks = slices.Clone(v.Disks)
		if repath {
			other.Disks[0].Image = "发行版/other"
		} else {
			other.Firmware = "bios"
		}
		if _, _, err := v.configure(other, false); err == nil {
			t.Fatal("edited immutable image or firmware")
		}
	}
}

func TestManagedSubdirectories(t *testing.T) {
	v := sampleGuest()
	v.Disks[0].Image = "production/db/test"
	v.Disks = append(v.Disks, VMDisk{Pool: "lake", Slot: 2, Size: 1, Image: "production/other", Format: "raw"})
	root := t.TempDir()
	tree := guestFolders(v, root, "/srv")
	if len(tree) != 3 || tree[root]["production"].Format != imageDirectory || tree[root+"/production/db"]["test.raw"].Slot != 1 {
		t.Fatal(tree)
	}
	mkdir := func(p string) {
		if e := os.MkdirAll(p, 0710); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(p, 0710); e != nil {
			t.Fatal(e)
		}
	}
	mkdir(root)
	mkdir(root + "/production")
	mkdir(root + "/production/db")
	for dir, files := range tree {
		for name, d := range files {
			if d.Format == imageDirectory {
				continue
			}
			file := filepath.Join(dir, name)
			size := int64(d.Size) << 30
			if name == "boot.iso" {
				size = v.ISOSize
			}
			if e := os.WriteFile(file, nil, 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Truncate(file, size); e != nil {
				t.Fatal(e)
			}
		}
		handle, e := checkImageDir(dir, files, v.ISOSize)
		if e != nil {
			t.Fatal(dir, e)
		}
		handle.Close()
	}
	if e := os.Rename(root+"/production/db", root+"/hidden"); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(root+"/hidden", root+"/production/db"); e != nil {
		t.Fatal(e)
	}
	if handle, e := checkImageDir(root+"/production", tree[root+"/production"], v.ISOSize); e == nil {
		handle.Close()
		t.Fatal("symlink folder accepted")
	}
	line := `1 2 8:1 / /srv/data/vm-images/uuid/other\040item rw - ext4 /dev/vda1 rw`
	if checkMediaMountTable(line, map[string]bool{"/srv/data/vm-images": true}) == nil || checkMediaMountTable(line, map[string]bool{"/srv/data/vm": true}) != nil {
		t.Fatal("same-device bind mount")
	}
}
