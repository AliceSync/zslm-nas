package host

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestInventoryNeverReusesRecordedDeviceNames(t *testing.T) {
	old := NewDemo(t.TempDir()).disks[:2]
	old[0].WWN = "original"
	v := Volume{Name: "tide", Disks: old, Stage: "ready"}
	current := slices.Clone(old)
	current[0].Name = "vdf"
	current[0].Device = "254:80"
	current[0].Sequence = "78"
	current[1].Serial = "someone-else"
	current[1].Blocked = ""
	r, e := inventoryReply(current, nil, []Volume{v}, nil)
	if e != nil {
		t.Fatal(e)
	}
	got := r.Members["tide"]
	if got[0] != (MemberStatus{"matched", "vdf"}) || got[1] != (MemberStatus{"missing", ""}) || v.Disks[0].Name != "sda" || r.Disks[1].Blocked != "" {
		t.Fatal(got, r.Disks)
	}
	for state, change := range map[string]func([]Disk){
		"changed":   func(d []Disk) { d[0].Size++ },
		"ambiguous": func(d []Disk) { d[1].WWN = "original" },
		"unknown":   func(d []Disk) { d[0].Sequence = "" },
	} {
		clone := slices.Clone(current)
		change(clone)
		_, report := resolveMembers(old, clone)
		if report[0] != (MemberStatus{State: state}) {
			t.Errorf("%s: %+v", state, report)
		}
	}
	_, ambiguous := resolveMembers([]Disk{old[0], old[0]}, current)
	for _, m := range ambiguous {
		if m != (MemberStatus{State: "ambiguous"}) {
			t.Fatal(m)
		}
	}
}

func TestRecordedEvenIfBareOrIncomplete(t *testing.T) {
	now := time.Now()
	base := NewDemo(t.TempDir()).disks
	req := Request{Owner: "test", Name: "newpool", Level: "1", Disks: []string{"sdc", "sdd"}}
	var p planner
	v, e := p.preview(req, base, now)
	if e != nil {
		t.Fatal(e)
	}
	originals := slices.Clone(base[2:4])
	originals[0].Name = "vdk"
	originals[0].WWN = "previous-wwn"
	originals[1].Name = "vdj"
	originals[1].WWN = "previous-wwn-2"
	originals[1].Serial = "old-serial"
	m := Machine{db: t.TempDir()}
	record := Volume{Name: "lost", Stage: "creating", Disks: originals}
	if e = secure.Save(m.recordFile(record.Name), record); e != nil {
		t.Fatal(e)
	}
	vs, e := m.savedVolumes()
	if e != nil {
		t.Fatal(e)
	}
	for _, stage := range []string{"creating", "assembled", "formatted", "ready"} {
		disks := slices.Clone(base)
		disks[3].WWN = "previous-wwn-2"
		vs[0].Stage = stage
		if e = reserveRecorded(vs, disks); e != nil {
			t.Fatal(e)
		}
		for _, i := range []int{2, 3} {
			if !strings.Contains(disks[i].Blocked, "lost") {
				t.Fatal(stage, disks[i])
			}
		}
		if _, e = p.preview(req, disks, now); e == nil {
			t.Fatal("reserved drive passed", stage)
		}
	}
	// A record created after preview must invalidate the pending ticket even
	// when every property of the disk is otherwise unchanged.
	if e = reserveRecorded(vs, base); e != nil {
		t.Fatal(e)
	}
	if _, e = p.consume(Request{Token: v.Token, Confirm: v.Phrase, Owner: req.Owner}, base, now); e == nil {
		t.Fatal("reserved drive allowed at commit")
	}
	if e = reserveRecorded([]Volume{{Name: "bad"}}, base); e == nil {
		t.Fatal("empty record accepted")
	}
}

func TestRecordReadErrorsNeverMeanNoReservations(t *testing.T) {
	m := Machine{db: filepath.Join(t.TempDir(), "missing")}
	if _, e := m.savedVolumes(); e == nil {
		t.Fatal("missing database")
	}
	m.db = t.TempDir()
	if e := os.Symlink(m.recordFile("ghost"), m.recordFile("dangling")); e != nil {
		t.Fatal(e)
	}
	if _, e := m.savedVolumes(); e == nil {
		t.Fatal("record link accepted")
	}
	m.db = t.TempDir()
	if e := os.WriteFile(m.recordFile("bad"), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := m.savedVolumes(); e == nil {
		t.Fatal("corrupt record accepted")
	}
}
