package host

import (
	"github.com/AliceSync/zslm-nas/internal/secure"
	"testing"
	"time"
)

func TestPoolLabelIsNotDeviceIdentity(t *testing.T) {
	d := NewDemo(t.TempDir())
	req := Request{Op: "plan", DisplayName: "家庭相册 · 第 2 卷", Level: "single", Disks: []string{"sdc"}, Owner: "owner"}
	p, e := d.Do(t.Context(), req)
	if e != nil || p.Plan.DisplayName != req.DisplayName || !volumeName.MatchString(p.Plan.Name) {
		t.Fatal(p.Plan, e)
	}
	if _, e = d.Do(t.Context(), Request{Op: "commit", Token: p.Plan.Token, Confirm: p.Plan.Phrase, Owner: req.Owner, DisplayName: "wrong"}); e != nil {
		t.Fatal(e)
	}
	v := d.volumes[len(d.volumes)-1]
	if v.DisplayName != req.DisplayName {
		t.Fatal("plan label was replaced")
	}
	m := &Machine{db: t.TempDir()}
	if e = secure.Save(m.recordFile(v.Name), v); e != nil {
		t.Fatal(e)
	}
	edit := Request{Op: "pool-label", Name: v.Name, Token: v.LabelVersion(), DisplayName: "映像ライブラリ"}
	if _, e = m.Do(t.Context(), edit); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Do(t.Context(), edit); e == nil {
		t.Fatal("stale update")
	}
	vols, e := m.savedVolumes()
	if e != nil || len(vols) != 1 || vols[0].DisplayName != edit.DisplayName || v.RegistrationID() != vols[0].RegistrationID() {
		t.Fatal(e, vols)
	}
	edit.Name = "ocean"
	edit.Token = d.volumes[0].LabelVersion()
	edit.DisplayName = req.DisplayName
	if _, e = d.Do(t.Context(), edit); e == nil {
		t.Fatal("duplicate")
	}
	for _, bad := range []string{"..", "foo/bar", "a\u202eb", "x\n", " one", "X\\d", "a\x00b", "<html>"} {
		req.DisplayName = bad
		if _, e = d.plans.preview(req, NewDemo(t.TempDir()).disks, time.Now()); e == nil {
			t.Fatal(bad)
		}
	}
}
