package host

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestPhysicalMembersSurviveReorderOnly(t *testing.T) {
	base := []Disk{
		{Name: "sda", Serial: "unrelated", Device: "8:0", Sequence: "23", WWN: "W0", Size: 1 << 31, Sector: 512},
		{Name: "sdb", Serial: "first", Device: "8:16", Sequence: "24", WWN: "W1", Size: 1 << 31, Sector: 512},
		{Name: "sdc", Serial: "second", Device: "8:32", Sequence: "25", WWN: "W2", Size: 1 << 31, Sector: 512},
	}
	old := slices.Clone(base[1:])
	old[0].Name, old[1].Name = "vde", "vdd"
	old[0].Sequence, old[1].Sequence = "2", "3"
	old[0].Device, old[1].Device = "254:1", "254:2"
	old[1].Serial = ""
	names := []string{"sdc", "sdb"}
	got, e := identify(old, names, base)
	if e != nil || !reflect.DeepEqual(got, base[1:]) {
		t.Fatal("reordered media rejected", got, e)
	}
	cases := map[string]func([]Disk){
		"missing serial":     func(d []Disk) { d[1].Serial = "" },
		"serial changed":     func(d []Disk) { d[1].Serial = "replacement" },
		"wwn changed":        func(d []Disk) { d[2].WWN = "W3" },
		"cloned":             func(d []Disk) { d[0].Serial = d[1].Serial },
		"duplicate wwn":      func(d []Disk) { d[0].WWN = d[2].WWN },
		"invalid generation": func(d []Disk) { d[1].Sequence = "" },
		"invalid device":     func(d []Disk) { d[1].Device = ":" },
		"smaller":            func(d []Disk) { d[1].Size-- },
		"sector":             func(d []Disk) { d[2].Sector = 4096 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			now := slices.Clone(base)
			change(now)
			if _, e := identify(old, names, now); e == nil {
				t.Error("untrusted disk accepted")
			}
		})
	}
	for _, bad := range [][]string{{"sdb"}, {"sda", "sdb"}, {"sda", "sdb", "sdc"}, {"sdb", "sdb"}} {
		if _, e := identify(old, bad, base); e == nil {
			t.Fatal(bad)
		}
	}
	old[0] = old[1]
	if _, e := identify(old, names, base); e == nil {
		t.Error("ambiguous record")
	}
}
func TestWritableStateRequiresKnownHealthyArray(t *testing.T) {
	for _, v := range []string{"read-auto", "clean", "active", "active-idle"} {
		if !(Array{State: v}).WritableState() {
			t.Errorf("unexpectedly blocked %q", v)
		}
	}
	for _, v := range []string{"readonly", "clear", "suspended", "inactive", "write-pending", "", "new-state"} {
		if (Array{State: v}).WritableState() {
			t.Errorf("unexpectedly accepted %q", v)
		}
	}
}

func TestRetirementRequiresObservedReadiness(t *testing.T) {
	v := Volume{UUID: newID(), Level: "5", Stage: "ready", Disks: make([]Disk, 3)}
	a := Array{Device: "md127", UUID: v.UUID, Level: "raid5", State: "write-pending", Sync: "idle", Disks: []string{"vda", "vdb", "vdc"}, Size: 4 << 30}
	reads := 0
	next := func() []Array {
		reads++
		if reads == 2 {
			a.State = "clean"
		}
		return []Array{a}
	}
	if _, e := retirementArray(t.Context(), v, next); e != nil || reads != 2 {
		t.Fatal(e, reads)
	}
	a.Degraded = 1
	if _, e := retirementArray(t.Context(), v, next); e == nil {
		t.Fatal("accepted degraded array")
	}
	a.Degraded = 0
	a.Sync = "recover"
	if _, e := retirementArray(t.Context(), v, next); e == nil {
		t.Fatal("accepted recovery")
	}
	a.Sync = "idle"
	a.UUID = newID()
	if _, e := retirementArray(t.Context(), v, next); e == nil {
		t.Fatal("accepted wrong UUID")
	}
}

func TestRegistrationSurvivesRebootButNotReadoption(t *testing.T) {
	v := Volume{Name: "atlas", Level: "raid1", UUID: "raid-id", FSID: "file-system", Created: time.Now()}
	id := v.RegistrationID()
	v.Created = v.Created.UTC()
	v.Mounted = true
	v.Stage = "ready"
	v.Disks = []Disk{{Name: "sdf", Sequence: "17"}}
	if v.RegistrationID() != id {
		t.Fatal("transient metadata changed a registration")
	}
	for _, change := range []func(*Volume){
		func(v *Volume) { v.UUID += "2" },
		func(v *Volume) { v.FSID += "2" },
		func(v *Volume) { v.Created = v.Created.Add(time.Nanosecond) },
		func(v *Volume) { v.Name += "2" },
	} {
		other := v
		change(&other)
		if other.RegistrationID() == id {
			t.Fatal("a replacement registration matched its predecessor")
		}
	}
}
