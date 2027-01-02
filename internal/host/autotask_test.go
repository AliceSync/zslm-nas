package host

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/addon"
)

func TestAutoTaskAgentRejectsUnapprovedInput(t *testing.T) {
	ctx := t.Context()
	r := &recorder{data: "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"}
	m := &Machine{db: t.TempDir(), r: r}
	st, err := m.taskStatus(ctx)
	if err != nil || st.Installed || st.Data || st.Running || st.Enabled || len(st.Token) != 64 {
		t.Fatal(err, st)
	}
	version := addon.Releases()[0].Version
	if _, e := m.InstallAutoTask(ctx, "other", st.Token, bytes.NewBuffer(nil)); !errors.Is(e, addon.ErrVersion) {
		t.Fatal(e)
	}
	if _, e := m.InstallAutoTask(ctx, version, strings.Repeat("d", 64), bytes.NewBuffer(nil)); !errors.Is(e, errTaskChanged) {
		t.Fatal(e)
	}
	if _, e := m.InstallAutoTask(ctx, version, st.Token, bytes.NewBufferString("not an executable")); !errors.Is(e, errNoAppPool) {
		t.Fatal(e)
	}
	if _, e := os.Lstat(m.taskDir()); !os.IsNotExist(e) {
		t.Fatal("unverified submission wrote to disk", e)
	}
	if e := m.taskUnit(ctx, "daemon-reload"); e == nil {
		t.Fatal("unapproved command")
	}
	for _, a := range r.calls {
		if !slices.Equal(a[:3], []string{systemctl, "show", addon.Unit}) {
			t.Fatal(a)
		}
	}
	if !slices.Contains(JournalUnits(), addon.Unit) || slices.Contains(services, addon.Unit) {
		t.Fatal("component service visibility")
	}
}
func TestAutoTaskStorageAndUninstall(t *testing.T) {
	r := &recorder{data: "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"}
	m := &Machine{db: t.TempDir(), r: r}
	ctx := t.Context()
	if e := os.Mkdir(m.taskDir(), 0700); e != nil {
		t.Fatal(e)
	}
	data := filepath.Join(m.taskDir(), taskData)
	target := filepath.Join(m.taskDir(), taskProgram)
	outside := filepath.Join(m.db, "outside")
	if os.WriteFile(outside, []byte("preserve"), 0600) != nil || os.Symlink(outside, data) != nil || os.Symlink(outside, target) != nil {
		t.Fatal("fixture")
	}
	st, e := m.taskStatus(ctx)
	if e != nil || !st.StorageError || st.Warning == "" || st.Version != "" {
		t.Fatal(st, e)
	}
	if _, e := m.controlAutoTask(ctx, Request{Action: "start", Token: st.Token}); e == nil {
		t.Fatal("invalid data")
	}
	if _, e := m.controlAutoTask(ctx, Request{Action: "uninstall", Token: "wrong"}); !errors.Is(e, errTaskChanged) {
		t.Fatal(e)
	}
	if _, e := m.controlAutoTask(ctx, Request{Action: "uninstall", Token: st.Token}); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(outside); e != nil || string(b) != "preserve" {
		t.Fatal("link target was modified", e)
	}
	if _, e := os.Readlink(data); e != nil {
		t.Fatal("data removed", e)
	}
	if _, e := os.Lstat(target); !os.IsNotExist(e) {
		t.Fatal("target left", e)
	}
	// A skipped systemd ConditionPathExists is not a successful launch.
	if m.taskStart(ctx) == nil {
		t.Fatal("inactive service reported success")
	}
	if !slices.Equal(r.calls[len(r.calls)-1], []string{systemctl, "stop", addon.Unit}) {
		t.Fatal("no cleanup")
	}
}

func TestManualPowerWaitsForDetachedInstall(t *testing.T) {
	m := NewMachine(0, 0)
	m.db = t.TempDir()
	m.r = &recorder{}
	m.addonMu.Lock()
	defer m.addonMu.Unlock()
	for _, action := range []string{"reboot", "poweroff"} {
		err := m.power(t.Context(), Request{Action: action, Confirm: strings.ToUpper(action)})
		if err == nil || !strings.Contains(err.Error(), "附加组件") {
			t.Fatal(action, err)
		}
	}
	if len(m.r.(*recorder).calls) != 0 {
		t.Fatal("issued system commands during a transaction")
	}
}

func TestPowerCanCheckDuringReadOnlyDiscovery(t *testing.T) {
	m := NewMachine(0, 0)
	m.db = t.TempDir()
	// This fixture always reports a running VM. It must never reach power dispatch.
	check := &recorder{data: "active-test-guest\n"}
	m.r = check
	m.addonMu.RLock()
	defer m.addonMu.RUnlock()
	m.vmMu.RLock()
	defer m.vmMu.RUnlock()
	err := m.power(t.Context(), Request{Action: "reboot", Confirm: "REBOOT"})
	if len(check.calls) != 1 || check.calls[0][0] != virsh || err == nil || !strings.Contains(err.Error(), "请先正常关闭") {
		t.Fatal("passive reads should allow the VM safety check", check.calls, err)
	}
}
