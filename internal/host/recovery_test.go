package host

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func recoveryFixture() (Volume, []Disk, Array) {
	inv := []Disk{
		{Name: "vda", Serial: "first", WWN: "id1", Device: "252:0", Sequence: "1", Sector: 512, Size: 2 << 30},
		{Name: "vdb", Serial: "second", WWN: "id2", Device: "252:16", Sequence: "2", Sector: 512, Size: 2 << 30},
		{Name: "vdc", Serial: "third", WWN: "id3", Device: "252:32", Sequence: "3", Sector: 512, Size: 4 << 30},
	}
	v := Volume{Name: "mirror", Level: "1", Stage: "ready", Disks: slices.Clone(inv[:2]), UUID: "00000000-1111-2222-3333-444444444444", FSID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Created: time.Unix(200, 0)}
	a := Array{Device: "md127", Level: "raid1", UUID: v.UUID, State: "clean", Sync: "idle", Size: 2 << 30, Disks: []string{"vda", "vdb"}, Degraded: 1}
	return v, inv, a
}
func TestReplacementRequiresOneIdentifiedFailure(t *testing.T) {
	v, inv, a := recoveryFixture()
	slots := map[string]mdSlot{"vda": {"in_sync", "0"}, "vdb": {"faulty", "none"}}
	i, fault, ds, e := failedMD(v, a, inv, slots)
	if e != nil || i != 1 || fault != "vdb" || len(ds) != 1 || ds[0].Name != "vda" {
		t.Fatalf("fault not identified %d %q %v", i, fault, e)
	}
	for _, state := range []string{"in_sync", "blocked", "replacement", "spare", "", "faulty,blocked"} {
		slots["vdb"] = mdSlot{state, "1"}
		if _, _, _, e := failedMD(v, a, inv, slots); e == nil {
			t.Fatal("unsafe state accepted", state)
		}
	}
	delete(slots, "vdb")
	a.Disks = []string{"vda"}
	i, fault, _, e = failedMD(v, a, inv[:1], slots)
	if e != nil || i != 1 || fault != "" {
		t.Fatal("missing drive required blind remove")
	}
	inv[1].WWN = "other"
	if _, _, _, e = failedMD(v, a, inv, slots); e == nil {
		t.Fatal("mismatched WWN")
	}
	a.Degraded = 0
	if _, _, _, e = failedMD(v, a, inv[:1], slots); e == nil {
		t.Fatal("healthy array rejected as failed")
	}
}
func TestReplacementIsReservedAndPreservesIdentity(t *testing.T) {
	v, inv, _ := recoveryFixture()
	vs := []Volume{v}
	options, e := replacementChoices(inv[1], inv, vs, HealthReport{})
	if e != nil || len(options) != 1 || options[0].Name != "vdc" {
		t.Fatal(options, e)
	}
	for _, bad := range []func(*Disk){
		func(d *Disk) { d.Size = 1 << 30 }, func(d *Disk) { d.Sector = 4096 }, func(d *Disk) { d.DataPartition = "part" },
		func(d *Disk) { d.Serial = inv[0].Serial }, func(d *Disk) { d.Mounts = []string{"/"} }, func(d *Disk) { d.FSType = "ext4" },
		func(d *Disk) { d.Blocked = "active" }, func(d *Disk) { d.Sequence = "" }, func(d *Disk) { d.Name = "../vdc" },
	} {
		all := slices.Clone(inv)
		bad(&all[2])
		if choices, _ := replacementChoices(inv[1], all, vs, HealthReport{}); len(choices) != 0 {
			t.Fatal("unsafe target", choices)
		}
	}
	v.Replacement = &Replacement{Index: 1, Started: time.Now(), Disk: inv[2]}
	if options, _ := replacementChoices(inv[1], inv, []Volume{v}, HealthReport{}); len(options) != 0 {
		t.Fatal("replacement offered to a new array")
	}
	next, e := v.nextSet()
	if e != nil || v.RegistrationID() != next.RegistrationID() || next.Replacement != nil || v.Disks[1].Serial == next.Disks[1].Serial {
		t.Fatal("lost identity or overwritten original")
	}
	for _, i := range []int{-1, 2, 1000} {
		v.Replacement.Index = i
		if validRecoveryVolume(v) {
			t.Fatal("invalid slot", i)
		}
	}
}
func TestPrivateSingleUseReplacementReview(t *testing.T) {
	var m Machine
	var r Recovery
	v, all, a := recoveryFixture()
	p := repairProbe{old: 1, array: a, fault: "vdb", members: all[:1]}
	now := time.Now()
	fingerprint := p.seal(v, all[2])
	req := Request{Owner: "one", Op: "replace-plan", Name: v.Name}
	get := func() Request {
		if e := m.ticket(now, req, fingerprint, &r); e != nil {
			t.Fatal(e)
		}
		return Request{Owner: req.Owner, Op: "replace", Name: req.Name, Token: r.Token}
	}
	wrong := get()
	wrong.Owner = "two"
	if m.ticket(now, wrong, fingerprint, &r) == nil {
		t.Fatal("foreign owner")
	}
	if m.ticket(now.Add(2*time.Minute), get(), fingerprint, &r) == nil {
		t.Fatal("expired ticket")
	}
	d := all[2]
	d.Sequence = "4"
	if m.ticket(now, get(), p.seal(v, d), &r) == nil {
		t.Fatal("device generation changed")
	}
	moved := p
	moved.faultDisk = all[1]
	moved.faultDisk.Sequence = "99"
	if m.ticket(now, get(), moved.seal(v, all[2]), &r) == nil {
		t.Fatal("faulty member changed after preview")
	}
	ok := get()
	if m.ticket(now, ok, fingerprint, &r) != nil || m.ticket(now, ok, fingerprint, &r) == nil {
		t.Fatal("replay")
	}
	var result Recovery
	mdProgress(&result, Array{Progress: "1024 / 4096"}, "512")
	if result.Seconds != 3 || result.Rate != 512 {
		t.Fatal(result)
	}
}
func TestZFSReplaceUsesOnlyCorroboratedGUID(t *testing.T) {
	v, ds, _ := recoveryFixture()
	v.UUID = "901"
	v.FSID = "902"
	v.Level = "zfs-mirror"
	v.Filesystem = "zfs"
	raw := `pool: zslm_mirror
 state: DEGRADED
config:
 NAME STATE READ WRITE CKSUM
 zslm_mirror DEGRADED 0 0 0
   mirror-0 DEGRADED 0 0 0
     /dev/vda1 ONLINE 0 0 0
     /dev/vdb1 OFFLINE 0 0 0
errors: No known data errors
`
	ids := strings.NewReplacer("/dev/vda1", "1011", "/dev/vdb1", "2022", "mirror-0", "3033").Replace(raw)
	i, fault, good, e := failedZFS(v, ds, raw, ids)
	if e != nil || fault != "2022" || i != 1 || len(good) != 1 || good[0].Name != "vda" {
		t.Fatal(i, fault, e)
	}
	absent := strings.Replace(raw, "/dev/vdb1 OFFLINE", "2022 UNAVAIL", 1)
	if i, _, _, e = failedZFS(v, ds[:1], absent, strings.Replace(ids, "OFFLINE", "UNAVAIL", 1)); e != nil || i != 1 {
		t.Fatal(e)
	}
	for _, bad := range [][2]string{
		{"mirror-0", "raidz1-0"}, {"OFFLINE", "ONLINE"}, {"ONLINE", "OFFLINE"}, {"No known data errors", "1 data error"},
		{"/dev/vdb1", "/dev/vdc1"}, {"/dev/vda1", "/dev/vdc1"}, {"ONLINE 0", "ONLINE 1"}, {"state: DEGRADED", "state: ONLINE"},
	} {
		if _, _, _, e = failedZFS(v, ds, strings.Replace(raw, bad[0], bad[1], 1), ids); e == nil {
			t.Fatal(bad)
		}
	}
	for _, id := range []string{"../bad", "1011", "901", "0"} {
		if _, _, _, e = failedZFS(v, ds, raw, strings.Replace(ids, "2022", id, 1)); e == nil {
			t.Fatal("accepted leaf", id)
		}
	}
}

func TestRecheckOnlyReadsAfterChangingMembers(t *testing.T) {
	v, inv, _ := recoveryFixture()
	now := time.Now()
	if recheckTopology("recovery-status", v, errRebuild, now) {
		t.Fatal("no replacement")
	}
	v.Replacement = &Replacement{Index: 1, Disk: inv[2], Started: now}
	for _, err := range []error{nil, errIdentity, errFSID, errPlan, errReplacement, errRebuild} {
		for _, op := range []string{"recovery-open", "recovery-status", "recovery-check", "replace-plan", "replace", "mount"} {
			want := op == "recovery-status" && (err == errReplacement || err == errRebuild)
			if recheckTopology(op, v, err, now) != want {
				t.Fatal(op, err)
			}
		}
	}
	for _, at := range []time.Time{now.Add(-time.Second), now.Add(90 * time.Second), now.Add(4 * time.Hour)} {
		if recheckTopology("recovery-status", v, errReplacement, at) {
			t.Fatal("outside settling window")
		}
	}
	v.Replacement.Checked = "recorded"
	if recheckTopology("recovery-status", v, errRebuild, now) {
		t.Fatal("verification started")
	}
}
