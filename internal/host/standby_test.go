package host

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestStandbyHardwareBounds(t *testing.T) {
	for minutes, timer := range map[int]int{0: 0, 1: 12, 5: 60, 20: 240, 30: 241, 60: 242, 330: 251} {
		p := StandbyPolicy{minutes, 15}
		got, err := p.ataTimer()
		if err != nil || timer != got {
			t.Fatalf("%d: got %d, %v", minutes, got, err)
		}
	}
	for _, p := range []StandbyPolicy{{21, 15}, {31, 15}, {360, 15}, {-1, 15}, {20, 4}, {20, 31}} {
		if _, err := p.ataTimer(); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
	p := StandbyPolicy{90, 10}
	args, timeout, e := driveArgs(Request{Op: "disk-settings", Standby: &p})
	if e != nil || timeout != 10*time.Second || !slices.Equal(args, []string{"--set=standby,243"}) {
		t.Fatal(args, timeout, e)
	}
	for _, r := range []Request{{Op: "disk-test", Action: "conveyance"}, {Op: "disk-test", Action: "--set=standby,now"}, {Op: "disk-test", Action: "short", Standby: &p}, {Op: "disk-settings", Action: "long", Standby: &p}, {Op: "disk-settings"}} {
		if _, _, err := driveArgs(r); err == nil {
			t.Error("unexpected command", r)
		}
	}
}

func TestStandbyRefusesChangedAndInUseDisks(t *testing.T) {
	d := NewDemo(t.TempDir())
	inv, e := d.Do(t.Context(), Request{Op: "inventory"})
	if e != nil {
		t.Fatal(e)
	}
	c := inv.DiskControls["sdc"]
	if c.Token == "" || inv.DiskControls["nvme0n1"].Blocked == "" || inv.DiskControls["sda"].Token == "" {
		t.Fatal(inv.DiskControls)
	}
	req := Request{Op: "disk-settings", Name: "sdc", Standby: &StandbyPolicy{30, 15}, Token: c.Token}
	if _, e = d.Do(t.Context(), req); e != nil {
		t.Fatal(e)
	}
	again, e := d.Do(t.Context(), Request{Op: "monitor"})
	if e != nil || !reflect.DeepEqual(again.DiskControls["sdc"].Policy, req.Standby) {
		t.Fatal(again.DiskControls, e)
	}
	if _, e = d.Do(t.Context(), Request{Op: "disk-test", Action: "short", Name: "sdc", Token: c.Token}); e != nil {
		t.Fatal(e)
	}
	original := d.disks[2]
	for _, change := range []func(*Disk){
		func(x *Disk) { x.Serial = "replaced" }, func(x *Disk) { x.Sequence = "992" }, func(x *Disk) { x.ATA = false },
		func(x *Disk) { x.Serial = d.disks[1].Serial }, func(x *Disk) { x.Mounts = []string{"/"} },
		func(x *Disk) { x.FSType = "swap" }, func(x *Disk) { x.Bus = "usb" }, func(x *Disk) { x.Rotational = false },
		func(x *Disk) { x.Name = "../../sdc" }, func(x *Disk) { x.Serial = "" }, func(x *Disk) { x.Sector = 4096 },
	} {
		d.disks[2] = original
		change(&d.disks[2])
		if _, e = d.Do(t.Context(), req); e == nil {
			t.Errorf("accepted %+v", d.disks[2])
		}
	}
	d.disks[2] = original
	d.arrays[0].Degraded = 1
	req.Name = "sda"
	req.Token = inv.DiskControls["sda"].Token
	if _, e = d.Do(t.Context(), req); e == nil {
		t.Fatal("accepted degraded")
	}
	d.arrays[0].Degraded = 0
	d.arrays[0].Sync = "resync"
	if _, e = d.Do(t.Context(), req); e == nil {
		t.Fatal("accepted syncing")
	}
	d.arrays[0].Sync = "idle"
	d.disks[0].Mounts = []string{"/boot"}
	if _, e = d.Do(t.Context(), req); e == nil {
		t.Fatal("accepted system disk")
	}
}
func TestStandbyBootIdentity(t *testing.T) {
	m := Machine{db: t.TempDir()}
	d := NewDemo(t.TempDir()).disks[2]
	p := StandbyPolicy{90, 22}
	if e := secure.Save(m.policyPath(d), p); e != nil {
		t.Fatal(e)
	}
	next := d
	next.Name = "sdf"
	next.Device = "8:80"
	next.Sequence = "42"
	got, e := m.readStandby(next)
	if e != nil || got == nil || *got != p || driveTicket(next) == driveTicket(d) {
		t.Fatal("changed name", got, e)
	}
	next = d
	next.Serial = "different"
	if got, e = m.readStandby(next); e != nil || got != nil {
		t.Fatal("adopted other disk")
	}
	if e = os.Symlink(filepath.Base(m.policyPath(d)), m.policyPath(next)); e != nil {
		t.Fatal(e)
	}
	if _, e = m.readStandby(next); e == nil {
		t.Fatal("followed link")
	}
	if e = secure.Save(m.policyPath(d), StandbyPolicy{60, 0}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.readStandby(d); e == nil {
		t.Fatal("accepted unsafe policy")
	}
}

func TestMaintenanceMustBindLivePool(t *testing.T) {
	d := NewDemo(t.TempDir())
	inv, e := d.Do(t.Context(), Request{Op: "inventory"})
	if e != nil {
		t.Fatal(e)
	}
	v := inv.Volumes[0]
	r := Request{Op: "pool-maintenance", Name: v.Name, Token: v.UUID, Action: "check"}
	if _, e = d.Do(t.Context(), r); e != nil {
		t.Fatal(e)
	}
	for _, action := range []string{"repair", "scrub", "idle", "reshape", "check\nrepair"} {
		r.Action = action
		if _, e = d.Do(t.Context(), r); e == nil {
			t.Fatal("accepted", action)
		}
	}
	r.Action = "check"
	r.Token = "bad"
	if _, e = d.Do(t.Context(), r); e == nil {
		t.Fatal("accepted unknown UUID")
	}
	r.Token = v.UUID
	d.arrays[0].Degraded = 1
	if _, e = d.Do(t.Context(), r); e == nil {
		t.Fatal("accepted degraded")
	}
	inv.Arrays[0].Level = "raid5"
	v.Level = "5"
	v.Disks = append(v.Disks, inv.Disks[2])
	inv.Arrays[0].Disks = append(inv.Arrays[0].Disks, "sdc")
	count := uint64(8)
	inv.Arrays[0].Mismatch = &count
	m := Machine{}
	if m.maintenanceFor(v, inv).CanRepair {
		t.Fatal("no fresh check")
	}
	m.checks.Store(v.UUID, checkTag(v, v.Disks))
	st := m.maintenanceFor(v, inv)
	if !st.CanRepair {
		t.Fatal(st)
	}
	r.Action = "repair"
	if validateMaintenance(r, v, st) == nil {
		t.Fatal("missing acknowledgement")
	}
	r.Confirm = "REPAIR " + v.Name
	if e = validateMaintenance(r, v, st); e != nil {
		t.Fatal(e)
	}
	count = 0
	if m.maintenanceFor(v, inv).CanRepair {
		t.Fatal("no mismatches")
	}
	count = 8
	inv.Disks[2].Sequence = "12"
	if m.maintenanceFor(v, inv).CanRepair {
		t.Fatal("rebound member")
	}
	if s := scanSummary("  scan: scrub in progress\n  2% done\nconfig:\n  device"); s != "scrub in progress · 2% done" {
		t.Error(s)
	}
}
