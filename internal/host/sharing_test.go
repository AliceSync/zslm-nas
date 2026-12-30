package host

import (
	"reflect"
	"testing"
)

func TestSeparateFileServiceCommands(t *testing.T) {
	ctx := t.Context()
	r := &recorder{}
	for _, bad := range []string{"ssh", "enable --now", "stop", "restart", "enable"} {
		if _, e := controlSFTP(ctx, r, bad, ""); e == nil {
			t.Fatalf("allowed %q", bad)
		}
	}
	if len(r.calls) != 0 {
		t.Fatal(r.calls)
	}
	show := []string{systemctl, "show", "--no-pager", "--property=Id,ActiveState,UnitFileState,LoadState", shareUnit}
	start := []string{systemctl, "enable", "--now", shareUnit}
	stop := []string{systemctl, "disable", "--now", shareUnit}
	r.data = "Id=ssh.service\nActiveState=active\nUnitFileState=enabled\nLoadState=loaded\n"
	if _, e := controlSFTP(ctx, r, "enable", "pin"); e == nil || !reflect.DeepEqual(r.calls, [][]string{start, show, stop}) {
		t.Fatal("unverified service not rolled back", e, r.calls)
	}
	r.calls = nil
	r.data = "Id=" + shareUnit + "\nActiveState=active\nUnitFileState=enabled\nLoadState=loaded\n"
	ok, e := controlSFTP(ctx, r, "enable", "pin")
	if e != nil || !ok.SFTP.Enabled || !ok.SFTP.Running || ok.SFTP.Fingerprint != "pin" || !reflect.DeepEqual(r.calls, [][]string{start, show}) {
		t.Fatal(ok.SFTP, e, r.calls)
	}
	r.calls = nil
	r.data = "Id=" + shareUnit + "\nActiveState=inactive\nUnitFileState=disabled\nLoadState=loaded\n"
	off, e := controlSFTP(ctx, r, "disable", "")
	if e != nil || off.SFTP.Enabled || off.SFTP.Running || !reflect.DeepEqual(r.calls, [][]string{stop, show}) {
		t.Fatal(off.SFTP, e, r.calls)
	}
}
