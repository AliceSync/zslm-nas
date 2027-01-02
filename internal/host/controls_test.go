package host

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestCappedOutputDrainsEntirePipe(t *testing.T) {
	for _, n := range []int{0, 1, 21, 22, 50000} {
		out := &capped{limit: 21}
		data := bytes.Repeat([]byte{'z'}, n)
		// Hide WriteTo to exercise io.Copy's ReaderFrom fast path as well.
		count, err := io.Copy(out, struct{ io.Reader }{bytes.NewReader(data)})
		if err != nil || count != int64(n) || out.exceeded != (n > 21) || out.buf.Len() != min(n, 21) {
			t.Fatalf("len=%d copied=%d stored=%d exceeded=%t err=%v", n, count, out.buf.Len(), out.exceeded, err)
		}
		if k, e := out.Write([]byte("abcdef")); k != 6 || e != nil || out.buf.Len() != min(n+6, 21) || out.exceeded != (n+6 > 21) {
			t.Error("wrong cumulative budget", n)
		}
	}
}

func TestReadOnlyHostControls(t *testing.T) {
	r := &recorder{}
	m := &Machine{r: r}
	r.data = "Id=ssh.service\nLoadState=loaded\nDescription=OpenBSD=SSH\nActiveState=active\nUnitFileState=enabled\n\nId=cron.service\nLoadState=not-found\nActiveState=inactive\n\nDescription=NO ID\n"
	reply, err := m.Do(t.Context(), Request{Op: "services"})
	if err != nil || len(reply.Services) != 2 || reply.Services[0] != (Service{Name: "ssh.service", Description: "OpenBSD=SSH", Load: "loaded", Active: "active", Enabled: "enabled"}) || reply.Services[1].Load != "not-found" {
		t.Fatal(reply, err)
	}
	if len(r.calls) != 1 || !slices.Equal(r.calls[0][4:], services) {
		t.Fatalf("unexpected query %q", r.calls)
	}
	for _, tc := range []struct {
		req     Request
		data    string
		want    string
		command []string
	}{
		{Request{Op: "logs", Name: "zfs-load-module.service"}, "recent\n", "recent\n", []string{journalctl, "--no-pager", "--quiet", "-n", "100", "--output=short-iso", "--unit", "zfs-load-module.service"}},
		{Request{Op: "logs", Name: "cron.service"}, "recent\n", "recent\n", []string{journalctl, "--no-pager", "--quiet", "-n", "100", "--output=short-iso", "--unit", "cron.service"}},
		{Request{Op: "plugin", Name: "dedup", Action: "status"}, "active\n", "active", []string{systemctl, "show", "--property=ActiveState", "--value", "zslm-nas-plugin@dedup.service"}},
		{Request{Op: "plugin", Name: "verify", Action: "restart"}, "", "", []string{systemctl, "restart", "zslm-nas-plugin@verify.service"}},
	} {
		r.calls = nil
		r.data = tc.data
		x, e := m.Do(t.Context(), tc.req)
		if e != nil || x.Text != tc.want || !reflect.DeepEqual(r.calls, [][]string{tc.command}) {
			t.Fatal(x, e, r.calls)
		}
	}
	r.calls = nil
	if _, e := m.Do(t.Context(), Request{Op: "execute"}); e == nil || len(r.calls) != 0 {
		t.Fatal("unexpected dispatch")
	}
}

func TestNewArrayMatchesExactMembersAndState(t *testing.T) {
	p := Plan{Level: "5", Disks: []Disk{{Name: "sdb"}, {Name: "sdc"}, {Name: "sdd"}}}
	a := Array{Device: "md11", UUID: newID(), Level: "raid5", State: "active", Sync: "resync", Size: 1 << 30, Disks: []string{"sdb", "sdc", "sdd"}}
	if !matches(a, p) {
		t.Fatal("failed to identify exact match")
	}
	a.Degraded = 1
	a.Sync = "recover"
	if !matches(a, p) {
		t.Fatal("initial recovery should be permitted with all members present")
	}
	for _, stage := range []string{"formatted", "syncing", "ready"} {
		if mountCandidate(Volume{Level: p.Level, Disks: p.Disks, UUID: a.UUID, Stage: stage}, a) == nil {
			t.Fatal("initial RAID5 recovery may not publish", stage)
		}
	}
	for _, alter := range []func(*Array){
		func(a *Array) { a.Level = "raid6" },
		func(a *Array) { a.Disks = []string{"sdb", "sdd"} },
		func(a *Array) { a.Disks = []string{"sda", "sdc", "sdd"} },
		func(a *Array) { a.UUID = "" },
		func(a *Array) { a.State = "readonly" },
		func(a *Array) { a.Sync = "idle" },
		func(a *Array) { a.Degraded = -1 },
		func(a *Array) { a.Degraded = 2 },
		func(a *Array) { a.Device = "sdb" },
		func(a *Array) { a.Size = 0 },
	} {
		changed := a
		alter(&changed)
		if matches(changed, p) {
			t.Fatal("accepted mismatched or uncertain array", changed)
		}
	}
}

func TestFSIdentityFromProbe(t *testing.T) {
	r := &recorder{}
	m := &Machine{r: r}
	id := newID()
	valid := "DEVNAME=/dev/md2\nUUID=" + id + "\nTYPE=ext4\nUSAGE=filesystem\n"
	for _, raw := range []string{valid, "", strings.Replace(valid, id, "test", 1), strings.Replace(valid, "ext4", "ext3", 1), "TYPE=xfs\n" + valid, "UUID=" + newID() + "\n" + valid} {
		r.data = raw
		r.calls = nil
		got, e := m.filesystemID(t.Context(), "/dev/md2", "ext4")
		if (raw == valid) != (e == nil && got == id) || !reflect.DeepEqual(r.calls, [][]string{{blkid, "-p", "-o", "export", "/dev/md2"}}) {
			t.Fatal(raw, got, e, r.calls)
		}
	}
}

type domainRunner struct {
	id, state string
	actions   [][]string
}

func (r *domainRunner) run(_ context.Context, _ time.Duration, _ io.Reader, cmd string, args ...string) ([]byte, error) {
	if cmd != virsh || len(args) < 4 || args[0] != "--connect" || args[1] != "qemu:///system" {
		return nil, errors.New("unexpected command")
	}
	r.actions = append(r.actions, slices.Clone(args[2:]))
	switch args[2] {
	case "domuuid":
		return []byte(r.id + "\n"), nil
	case "domstate":
		return []byte(r.state + "\n"), nil
	}
	return nil, nil
}

func sampleGuest() VM {
	return VM{Name: "testvm", CPUs: 2, Memory: 1024, Disks: []VMDisk{{Slot: 1, Size: 4, Bus: "virtio", Pool: "lake", Format: "raw", Cache: "none"}}, Revision: 1, NIC: "virtio", CPUModel: "default", Video: "vga", ISOSize: 65536, UUID: newID(), Engine: "qemu", ISO: true, SHA256: strings.Repeat("a", 64)}
}

func TestDomainActionUsesRecordedUUID(t *testing.T) {
	guest := sampleGuest()
	r := &domainRunner{state: "running", id: newID()}
	m := &Machine{db: t.TempDir(), r: r, volumes: t.TempDir()}
	if e := secure.Save(m.vmRecord(guest.Name), guest); e != nil {
		t.Fatal(e)
	}
	act := func(action, phrase string) error {
		r.actions = nil
		_, e := m.Do(t.Context(), Request{Op: "vm", Name: guest.Name, Action: action, Confirm: phrase, Token: guest.UUID, Revision: guest.Revision})
		return e
	}
	if e := act("destroy", ""); e == nil || !reflect.DeepEqual(r.actions, [][]string{{"domuuid", "zslmnas-testvm"}}) {
		t.Fatal("unverified identity", e, r.actions)
	}
	list, e := m.Do(t.Context(), Request{Op: "vms"})
	if e != nil || len(list.VMs) != 1 || list.VMs[0].State != "unknown" {
		t.Fatal(list, e)
	}
	r.id = guest.UUID
	if e := act("shutdown", ""); e != nil || !reflect.DeepEqual(r.actions, [][]string{{"domuuid", "zslmnas-testvm"}, {"shutdown", guest.UUID}}) {
		t.Fatal(e, r.actions)
	}
	if e := act("delete", "DELETE testvm"); e == nil || len(r.actions) != 2 {
		t.Fatal("running delete", e, r.actions)
	}
	if e := act("eject", ""); e != nil || !slices.Equal(r.actions[len(r.actions)-1], []string{"change-media", guest.UUID, "sda", "--eject", "--config", "--live"}) {
		t.Fatal(e, r.actions)
	}
	if e := secure.Load(m.vmRecord(guest.Name), &guest); e != nil || guest.ISO {
		t.Fatal("eject not persisted", e)
	}
	r.state = "shut off"
	if e := act("delete", "DELETE OTHER"); e == nil || len(r.actions) != 2 {
		t.Fatal("missing confirmation", e, r.actions)
	}
	if e := act("delete", "DELETE testvm"); e == nil || len(r.actions) != 2 {
		t.Fatal("missing images must not undefine domain", e, r.actions)
	}
	if e := act("remove", ""); e == nil || len(r.actions) != 1 {
		t.Fatal("unknown action", e, r.actions)
	}
	if e := secure.Save(m.vmRecord("other"), guest); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Do(t.Context(), Request{Op: "vms"}); e == nil {
		t.Fatal("mismatched domain record")
	}
}

func TestDeleteImagesRequiresIntactManagedFiles(t *testing.T) {
	v := sampleGuest()
	for _, name := range []string{"normal", "missing", "unexpected", "symlink", "hardlink", "short", "permissions", "directory link", "directory mode"} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, v.Name)
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.Chmod(dir, 0710); e != nil {
				t.Fatal(e)
			}
			iso := filepath.Join(dir, "boot.iso")
			disk := filepath.Join(dir, "disk-01.raw")
			write := func(p string, size int64) {
				t.Helper()
				if e := os.WriteFile(p, nil, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Truncate(p, size); e != nil {
					t.Fatal(e)
				}
			}
			write(iso, 65536)
			var err error
			switch name {
			case "missing":
			case "symlink":
				err = os.Symlink(iso, disk)
			case "hardlink":
				write(disk, int64(v.Disks[0].Size)<<30)
				err = os.Link(disk, filepath.Join(base, "other"))
			case "short":
				write(disk, 1<<30)
			default:
				write(disk, int64(v.Disks[0].Size)<<30)
				switch name {
				case "unexpected":
					write(filepath.Join(dir, "other"), 1)
				case "directory link":
					link := filepath.Join(base, "link")
					err = os.Symlink(dir, link)
					dir = link
				case "directory mode":
					err = os.Chmod(dir, 0770)
				case "permissions":
					err = os.Chmod(iso, 0644)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			root, e := checkImageDir(dir, guestFolders(v, dir, "")[dir], v.ISOSize)
			if root != nil {
				root.Close()
			}
			if (e == nil) != (name == "normal") {
				t.Fatal("preflight", e)
			}
			if info, e := os.Lstat(iso); e != nil || info.Size() != 65536 {
				t.Fatal("preflight mutated directory", e)
			}
		})
	}
}

func TestGuestInstallIPCValidatesStream(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "host.sock")
	mock := NewDemo(dir)
	srv, l, e := local.Listen(sock, -1, 0600, Handler(mock, os.Getuid()))
	if e != nil {
		t.Fatal(e)
	}
	go srv.Serve(l)
	defer srv.Close()
	c := NewClient(sock)
	v := sampleGuest()
	b := make([]byte, 65536)
	copy(b[32769:], "CD001")
	v.Disks[0].Slot = 0
	v.Disks[0].Pool = "ocean"
	v.ISOSize = int64(len(b))
	if e = c.Install(t.Context(), v, bytes.NewReader(make([]byte, len(b)))); e == nil {
		t.Fatal("non-ISO stream accepted")
	}
	v.SHA256 = ""
	if e = c.Install(t.Context(), v, bytes.NewReader(b)); e != nil {
		t.Fatal(e)
	}
	if e = c.Install(t.Context(), v, bytes.NewReader(b)); e == nil {
		t.Fatal("duplicate VM accepted")
	}
	out, e := c.Do(t.Context(), Request{Op: "vms"})
	if e != nil || len(out.VMs) != 2 || out.VMs[1].Name != v.Name || out.VMs[1].State != "running" || out.VMs[1].SHA256 != secure.Digest(string(b)) {
		t.Fatal(e, out)
	}
}

func TestPowerReadiness(t *testing.T) {
	if e := powerReady(nil, ""); e != nil {
		t.Fatal(e)
	}
	if e := powerReady([]Array{{Sync: "idle"}}, ""); e != nil {
		t.Fatal(e)
	}
	for _, a := range []Array{{Sync: "idle", Degraded: 1}, {Sync: "resync"}, {Sync: "recover"}, {Sync: "unknown"}, {Sync: "idle", Degraded: -1}} {
		if powerReady([]Array{a}, "") == nil {
			t.Errorf("unsafe %+v", a)
		}
	}
	if powerReady(nil, "outside-guest") == nil {
		t.Fatal("active guest ignored")
	}
}
