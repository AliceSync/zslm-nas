package host

import (
	"errors"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOfflineChecksDoNotForceRepairs(t *testing.T) {
	for _, test := range []struct {
		format      string
		read, write []string
	}{
		{"ext4", []string{"-f", "-n"}, []string{"-f", "-p"}},
		{"xfs", []string{"-m", "256", "-n"}, []string{"-m", "256"}},
	} {
		for _, write := range []bool{false, true} {
			cmd, args, err := fsCommand(test.format, write)
			want := test.read
			if write {
				want = test.write
			}
			if err != nil || cmd == "" || !slices.Equal(args, want) {
				t.Fatal(cmd, args, err)
			}
		}
	}
	if _, _, err := fsCommand("zfs", true); err == nil {
		t.Fatal("block repair used for ZFS")
	}
	for _, test := range []struct {
		format        string
		write         bool
		code          int
		output        string
		clean, failed bool
	}{
		{"ext4", false, 0, "", true, false},
		{"ext4", false, 0, "Free blocks count wrong (1, counted=497998).\nFix? no\n", false, false},
		{"ext4", true, 1, "", true, false},
		{"ext4", false, 4, "", false, false},
		{"ext4", true, 4, "", false, true},
		{"ext4", false, 12, "", false, true},
		{"xfs", false, 1, "fatal error", false, true},
		{"xfs", false, 1, "Phase 7 - verify link counts...\nNo modify flag set, skipping filesystem flush and exiting.", false, false},
		{"xfs", true, 1, "", false, true},
		{"xfs", false, 2, "", false, true},
	} {
		ok, e := fsOutcome(test.format, test.write, test.code, test.output)
		if (e != nil) != test.failed || ok != test.clean {
			t.Fatal(test, ok, e)
		}
	}
	raw := fsText(strings.Repeat("长路径", 2000) + "\u001b危险\u202e\r\n核验")
	if len(raw) > 8192 || strings.ContainsAny(raw, "\u001b\u202e\r") || !strings.HasSuffix(raw, "危险\n核验") {
		t.Fatal("unsafe tool output")
	}
}

func TestMaintenanceHoldsSurviveAgentRestart(t *testing.T) {
	ctx := t.Context()
	m := NewMachine(0, 0)
	m.db = t.TempDir()
	m.r = &recorder{}
	v, _, _ := recoveryFixture()
	v.Stage = "offline"
	file := m.fsFile(v.Name)
	if e := secure.Save(m.recordFile(v.Name), v); e != nil {
		t.Fatal(e)
	}
	j := FSReport{ID: secure.Random(16), Registration: v.RegistrationID(), Boot: field("/proc/sys/kernel/random/boot_id"), Pin: secure.Digest("device"), Started: time.Now(), Status: "repairing", Text: "private"}
	save := func() {
		if e := secure.Save(file, j); e != nil {
			t.Fatal(e)
		}
	}
	save()
	if e := m.fsAllowed(ctx, v, false); !errors.Is(e, errBusyFS) {
		t.Fatal(e)
	}
	if e := m.power(ctx, Request{Action: "reboot", Confirm: "REBOOT"}); !errors.Is(e, errBusyFS) {
		t.Fatal(e)
	}
	if e := m.attach(ctx, v); !errors.Is(e, errBusyFS) {
		t.Fatal(e)
	}
	if len(m.r.(*recorder).calls) > 0 {
		t.Fatal("issued commands during maintenance")
	}
	if m.fsList(ctx, []Volume{v})[v.Name].Text != "" {
		t.Fatal("tool output in polling API")
	}
	data, e := m.fsRequest(ctx, Request{Op: "fs-result", Name: v.Name})
	if e != nil || data.FSResult.Text != "private" {
		t.Fatal("details", data.FSResult, e)
	}
	j.Boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	save()
	if m.fsReport(ctx, v).Status != "interrupted" || m.fsAllowed(ctx, v, true) == nil {
		t.Fatal("interrupted repair ignored")
	}
	j.Registration = secure.Digest("reused pool")
	save()
	if m.fsReport(ctx, v).Status != "" {
		t.Fatal("leaked old report to new identity")
	}
	if e := os.WriteFile(file, []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if m.fsAllowed(ctx, v, true) == nil || m.fsAllowed(ctx, v, false) == nil {
		t.Fatal("ignored malformed record")
	}
}
