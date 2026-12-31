//go:build linux && amd64

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func candidate() block {
	return block{Name: "vda", Type: "disk", Size: minDisk, Number: "252:0", Seq: 7, Sector: 512}
}

func TestDiskEligibility(t *testing.T) {
	empty := func(string) bool { return false }
	b := candidate()
	if why := eligibility(b, "11:0", empty); why != "" {
		t.Fatal(why)
	}
	for _, change := range []func(*block){
		func(b *block) { b.Name = "../vda" },
		func(b *block) { b.Name = "loop0" },
		func(b *block) { b.Type = "part" },
		func(b *block) { b.Number = "11:0" },
		func(b *block) { b.RO = true },
		func(b *block) { b.RM = true },
		func(b *block) { b.Tran = "usb" },
		func(b *block) { b.Size-- },
		func(b *block) { b.Sector = 1024 },
		func(b *block) { b.Seq = 0 },
		func(b *block) { b.FSType = "linux_raid_member" },
		func(b *block) { b.Children = []block{{Type: "part", FSType: "LVM2_member"}} },
		func(b *block) { b.Children = []block{{Type: "part", FSType: "zfs_member"}} },
		func(b *block) { b.Mountpoints = []string{"/"} },
		func(b *block) { b.Children = []block{{Type: "part", Mountpoints: []string{"[SWAP]"}}} },
		func(b *block) { b.Children = []block{{Type: "part", Children: []block{{Type: "raid1"}}}} },
		func(b *block) { b.Children = []block{{Type: "part", Number: "11:0"}} },
	} {
		d := b
		change(&d)
		if eligibility(d, "11:0", empty) == "" {
			t.Fatalf("accepted %#v", d)
		}
	}
	b.Children = []block{{Name: "vda1", Type: "part", Number: "252:1"}}
	if eligibility(b, "11:0", func(name string) bool { return name == "vda1" }) == "" {
		t.Fatal("in-use child")
	}
	if eligibility(b, "", empty) == "" {
		t.Fatal("missing installer identity")
	}
	for name, want := range map[string]string{"nvme1n2": "nvme1n2p3", "mmcblk0": "mmcblk0p3", "sda": "sda3", "vda": "vda3"} {
		b.Name = name
		if b.part(3) != "/dev/"+want {
			t.Fatal(b.part(3))
		}
	}
}

func TestDiskConfirmationIsExact(t *testing.T) {
	b := disk{block: candidate()}
	if verifySelection(b, "vda", []disk{b}) != nil {
		t.Fatal("same disk")
	}
	for _, s := range []string{"", "VDA", "vdb", "vda ", "/dev/vda", "vda\n"} {
		if verifySelection(b, s, []disk{b}) == nil {
			t.Fatal(s)
		}
	}
	for _, edit := range []func(*disk){
		func(d *disk) { d.Seq++ }, func(d *disk) { d.Serial = "different" },
		func(d *disk) { d.Number = "252:1" }, func(d *disk) { d.Size++ },
		func(d *disk) { d.Children = []block{{Name: "vda1"}} }, func(d *disk) { d.Blocked = "mounted" },
	} {
		changed := b
		edit(&changed)
		if verifySelection(b, "vda", []disk{changed}) == nil {
			t.Fatal(changed)
		}
	}
	if _, err := liveSource(); err == nil {
		t.Fatal("host must not pass live checks")
	}
	for _, preview := range []bool{true, false} {
		a := app{page: confirm, picked: b, preview: preview, typed: "vda"}
		a.start()
		if a.page != confirm {
			t.Fatal("unchecked install")
		}
		a.agree = true
		a.typed = "vdb"
		a.start()
		if a.page != confirm {
			t.Fatal("wrong device")
		}
		a.typed = "vda"
		a.preview = true
		a.start()
		if a.page != confirm {
			t.Fatal("preview install")
		}
	}
}

func TestNetworkValidation(t *testing.T) {
	iface := nic{Name: "enp0s1", MAC: "52:54:00:00:00:01"}
	n := network{Card: iface, Static: true, Address: "192.168.8.12/24", Gateway: "192.168.8.1", DNS: "192.168.8.1"}
	if err := n.validate(); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*network){
		func(n *network) { n.Card.Name = "--config" }, func(n *network) { n.Card.MAC += "\nDHCP=yes" },
		func(n *network) { n.Gateway = "192.168.7.1" }, func(n *network) { n.Gateway = "192.168.8.12" },
		func(n *network) { n.Address = "192.168.8.0/24" }, func(n *network) { n.Address = "192.168.8.255/24" },
		func(n *network) { n.Address = "::1/64" }, func(n *network) { n.DNS = "127.0.0.1\nX=1" },
		func(n *network) { n.Card.Wireless = true }, func(n *network) { n.Card = nic{} },
	} {
		bad := n
		edit(&bad)
		if bad.validate() == nil {
			t.Fatal(bad)
		}
	}
}

func TestWiFiScanAndProfile(t *testing.T) {
	names := scanNames("\tSSID: \\xe6\\xb5\\xb7\\xe8\\xbe\\xb9\n\tSSID: \n\tSSID: A\\x0aB\n\tSSID: Home\n\tSSID: Home\n")
	if len(names) != 2 || names[0] != "海边" || names[1] != "Home" {
		t.Fatal(names)
	}
	for _, pw := range []string{"123", "long\npassword", strings.Repeat("a", 64)} {
		if _, e := wifiKey("Home", pw); e == nil {
			t.Fatal("bad password accepted")
		}
	}
	n := network{Card: nic{Name: "wlan0", MAC: "52:54:00:00:00:01", Wireless: true}, SSID: `A "quoted" SSID`}
	pw := "test-only!000"
	key, err := wifiKey(n.SSID, pw)
	if err != nil || len(key) != 64 {
		t.Fatal(err)
	}
	n.PSK = key
	root := t.TempDir()
	for _, path := range []string{"/etc/systemd/network", "/etc/systemd/system/multi-user.target.wants", "/usr/lib/systemd/system"} {
		if e := os.MkdirAll(root+path, 0755); e != nil {
			t.Fatal(e)
		}
	}
	unit := "/usr/lib/systemd/system/wpa_supplicant@.service"
	if err := os.WriteFile(root+unit, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if e := n.write(root); e != nil {
		t.Fatal(e)
	}
	path := root + "/etc/wpa_supplicant/wpa_supplicant-gnwifi0.conf"
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("wireless permissions")
	}
	conf := read(path)
	if strings.Contains(conf, pw) || strings.Contains(conf, n.SSID) || !strings.Contains(conf, key) {
		t.Fatal("unsafe supplicant config")
	}
	if !strings.Contains(read(root+"/etc/systemd/network/20-zslm-nas.network"), n.Card.MAC) {
		t.Fatal("network match")
	}
	spare := read(root + "/etc/systemd/network/30-zslm-nas-spare.network")
	for _, v := range []string{"Name=en* eth*", "ActivationPolicy=down", "RequiredForOnline=no", "DHCP=no", "IPv6AcceptRA=no", "LinkLocalAddressing=no"} {
		if !strings.Contains(spare+"\n", v+"\n") {
			t.Fatalf("spare NIC unexpectedly online: %s", spare)
		}
	}
	if dst, _ := os.Readlink(root + "/etc/systemd/system/multi-user.target.wants/wpa_supplicant@gnwifi0.service"); dst != unit {
		t.Fatal("systemd unit")
	}
}

func TestNewBootIdentifiers(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"etc", "boot/grub"} {
		if e := os.MkdirAll(filepath.Join(root, dir), 0755); e != nil {
			t.Fatal(e)
		}
	}
	old := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	next := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	if e := os.WriteFile(root+"/etc/fstab", []byte("UUID="+old+" / ext4 defaults 0 1\n"), 0644); e != nil {
		t.Fatal(e)
	}
	menu := root + "/boot/grub/grub.cfg"
	if e := os.WriteFile(menu, []byte("search "+old+"\nlinux /vmlinuz root=UUID="+old), 0644); e != nil {
		t.Fatal(e)
	}
	if e := bootConfig(root, next, "1234-ABCD"); e != nil {
		t.Fatal(e)
	}
	if strings.Count(read(menu), next) != 2 || strings.Contains(read(menu), old) || !strings.Contains(read(root+"/etc/fstab"), "1234-ABCD /boot/efi") {
		t.Fatal("stale UUIDs")
	}
}

func TestKeyMappingAndConfirmation(t *testing.T) {
	var k keyboard
	for _, test := range []struct {
		code  uint16
		value int32
		want  string
	}{
		{42, 1, ""}, {15, 1, "reverse"}, {2, 1, "!"}, {42, 0, ""}, {15, 1, "tab"}, {58, 1, ""}, {30, 1, "A"}, {2, 1, "1"}, {28, 2, ""},
	} {
		if k.translate(test.code, test.value) != test.want {
			t.Fatal(test)
		}
	}
	a := app{focus: "typed", typed: "vd"}
	clicked := false
	a.controls = []control{{id: "typed", value: &a.typed, limit: 3}, {id: "agree", click: func() { clicked = true }}}
	a.key("a")
	a.key("b")
	a.key("enter")
	if a.typed != "vda" || a.focus != "agree" || clicked {
		t.Fatal("unexpected text or action")
	}
	a.key(" ")
	if !clicked {
		t.Fatal("checkbox not activated")
	}
}

func TestPowerChoices(t *testing.T) {
	for _, page := range []page{welcome, writing, failure, success} {
		a := &app{page: page, focus: "restart"}
		a.control("exit", 0, 0, 10, 10, a.off)
		a.control("restart", 10, 0, 10, 10, a.restart)
		a.key("enter")
		if (page == success) != a.done || a.reboot != a.done {
			t.Fatalf("unexpected reboot on %v", page)
		}
		a.key("left")
		a.key("enter")
		if !a.done || a.reboot {
			t.Fatal("shutdown selection was not respected")
		}
	}
}

func TestMemberMustOptInAndConfirm(t *testing.T) {
	empty := func(string) bool { return false }
	for _, typ := range []string{"linux_raid_member", "zfs_member", "LVM2_member"} {
		b := candidate()
		b.Children = []block{{Name: "vda1", Number: "252:1", Size: 4 << 30, Type: "part", FSType: typ, UUID: "old"}}
		d := disk{block: b, Blocked: eligibility(b, "11:0", empty)}
		if d.available(false) || !d.available(true) || verifySelection(d, "vda", []disk{d}) == nil {
			t.Fatal("unguarded member", typ)
		}
		a := app{picked: d, page: storage}
		a.checkDisk()
		if a.page != storage {
			t.Fatal("guarded by default")
		}
		a.allowMembers = true
		a.checkDisk()
		if a.page != memberWarning || a.focus != "back" || a.agree {
			t.Fatal("missing extra confirmation")
		}
		a.acceptMember()
		if a.page != confirm || a.agree || a.typed != "" || verifySelection(a.picked, "vda", []disk{d}) != nil {
			t.Fatal("confirmation not bound")
		}
		p, e := a.picked.memberTargets()
		if e != nil || len(p) != 2 || p[0].path() != "/dev/vda1" || p[1].path() != "/dev/vda" {
			t.Fatal(p, e)
		}
		a.page = storage
		a.checkDisk()
		if a.picked.memberConfirmed {
			t.Fatal("member bypass on second visit")
		}
		a.acceptMember()
		changed := d
		changed.Children = append([]block{}, d.Children...)
		changed.Children[0].UUID = "other"
		if verifySelection(a.picked, "vda", []disk{changed}) == nil {
			t.Fatal("changed member identity")
		}
		for _, edit := range []func(*block){
			func(b *block) { b.RO = true },
			func(b *block) { b.Children[0].Mountpoints = []string{"/data"} },
			func(b *block) { b.Children[0].Number = "11:0" },
			func(b *block) { b.Children[0].Children = []block{{Type: "raid1"}} },
		} {
			q := b
			q.Children = append([]block{}, b.Children...)
			edit(&q)
			bad := disk{block: q, Blocked: eligibility(q, "11:0", empty)}
			if bad.available(true) {
				t.Fatal("bypassed active member", bad)
			}
		}
		unsafe := a.picked
		unsafe.Children = append([]block{}, unsafe.Children...)
		unsafe.Children[0].Name = "vdb1"
		if _, e := unsafe.memberTargets(); e == nil {
			t.Fatal("foreign device")
		}
	}
	b := candidate()
	b.FSType = "linux_raid_member"
	d := disk{block: b, Blocked: eligibility(b, "11:0", func(string) bool { return true })}
	if d.available(true) {
		t.Fatal("assembled member")
	}
	d.Blocked = eligibility(b, "11:0", empty)
	d.memberConfirmed = true
	targets, e := d.memberTargets()
	if e != nil || len(targets) != 1 || targets[0].path() != "/dev/vda" {
		t.Fatal(targets, e)
	}
}

func TestOldMemberCannotMatchNewPartitions(t *testing.T) {
	drive := candidate()
	drive.Children = []block{
		{Name: "vda2", Number: "252:2", Size: 2 << 30, Type: "part", FSType: "linux_raid_member"},
		{Name: "vda3", Number: "252:3", Size: 4 << 30, Type: "part", FSType: "zfs_member"},
	}
	d := disk{block: drive, Blocked: poolMember, memberConfirmed: true}
	targets, err := d.memberTargets()
	if err != nil || len(targets) != 3 {
		t.Fatal(targets, err)
	}
	for _, b := range targets[:2] {
		if b.Seq != drive.Seq || !b.acceptNode(b.path(), b.Number, b.Size) || b.acceptNode(b.path(), drive.Number, b.Size) ||
			b.acceptNode(b.path(), b.Number, b.Size+512) || drive.acceptNode(b.path(), b.Number, b.Size) {
			t.Fatal("partition identity lost", b.Name)
		}
	}
	if !drive.acceptNode(d.part(2), "252:2", 300<<20) || !drive.acceptNode(d.part(3), "252:3", drive.Size-(304<<20)) ||
		drive.acceptNode(d.part(1), "252:1", 2<<20) || drive.acceptNode(d.part(3), "252:0", drive.Size-(304<<20)) {
		t.Fatal("unexpected post-partition geometry")
	}
}
