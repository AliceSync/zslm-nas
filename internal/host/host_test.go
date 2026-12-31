package host

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestPlanProperties(t *testing.T) {
	base := NewDemo(t.TempDir()).disks
	now := time.Now()
	preview := Request{Name: "safe", Level: "1", Disks: []string{"sdd", "sdc"}, Owner: "abc"}
	var p planner
	for _, ids := range [][]string{{"sdc", "sdc"}, {"sda", "sdc"}, {"sdf", "nvme0n1"}, {"sdf", "../outside"}, {"sdb", "--force"}, {"sdc"}, {"sdc", "sdd", "sdc"}} {
		r := preview
		r.Disks = ids
		if _, e := p.preview(r, base, now); e == nil {
			t.Fatal(ids)
		}
	}
	for _, name := range []string{"", "local", "md0", "/dev/md0", "disk;rm", "x\n", "--name=test", "too_long_for_md5"} {
		r := preview
		r.Name = name
		if _, e := p.preview(r, base, now); e == nil {
			t.Fatal(name)
		}
	}
	for _, tc := range []struct {
		level string
		n     int
		data  float64
	}{{"1", 2, 1}, {"5", 3, 2}, {"6", 4, 2}, {"10", 4, 2}, {"10", 3, 1.5}, {"10", 2, 1}, {"1", 3, 1}, {"4", 3, 2}, {"5", 2, 0}, {"0", 2, 2}, {"single", 1, 1}, {"single", 2, 0}, {"zfs", 1, 1}, {"zfs", 2, 0}, {"zfs-mirror", 2, 1}, {"zfs-mirror", 3, 1}, {"zfs-stripe", 3, 3}, {"zfs-raidz3", 4, 1}, {"zfs-raidz1", 3, 2}, {"zfs-raidz2", 3, 1}, {"zfs-raidz2", 4, 2}} {
		r := preview
		r.Level = tc.level
		r.Disks = []string{"sdc", "sdd", "sde", "sdf"}[:tc.n]
		plan, e := p.preview(r, base, now)
		if (e != nil) != (tc.data == 0) || plan.Capacity != base[2].Size/2*int64(tc.data*2) {
			t.Fatal(tc, e)
		}
	}
	for _, change := range []string{"serial", "generation", "mount", "different owner", "expired", "confirmation", "device", "none"} {
		v, e := p.preview(preview, base, now)
		if e != nil {
			t.Fatal(e)
		}
		r := Request{Owner: preview.Owner, Token: v.Token, Confirm: v.Phrase}
		disks := slices.Clone(base)
		at := now
		switch change {
		case "serial":
			disks[2].Serial = "other"
		case "generation":
			disks[2].Sequence = "99"
		case "mount":
			disks[2].Mounts = []string{"/"}
		case "different owner":
			r.Owner = "other"
		case "expired":
			at = now.Add(2 * time.Minute)
		case "confirmation":
			r.Confirm += " "
		case "device":
			disks[2].Device = "8:99"
		}
		got, e := p.consume(r, disks, at)
		if (e == nil) != (change == "none") {
			t.Errorf("%s: %v", change, e)
		}
		if e == nil {
			want := []string{"--create", "/dev/md/gn_safe", "--metadata=1.2", "--name=gn_safe", "--level=1", "--raid-devices=2", "/dev/sdc", "/dev/sdd"}
			if !slices.Equal(arguments(got), want) {
				t.Fatal(arguments(got))
			}
		}
		if _, e = p.consume(Request{Token: v.Token, Owner: v.owner, Confirm: v.Phrase}, base, now); !errors.Is(e, errPlan) {
			t.Fatal("replayed ticket")
		}
	}
}

type recorder struct {
	calls [][]string
	data  string
}

func (r *recorder) run(_ context.Context, _ time.Duration, _ io.Reader, cmd string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{cmd}, args...))
	return []byte(r.data), nil
}
func TestServiceAllowList(t *testing.T) {
	ctx := context.Background()
	runner := &recorder{}
	for _, req := range []Request{
		{Op: "service", Name: "systemd.service", Action: "stop"},
		{Op: "plugin", Name: "x@escape", Action: "start"},
		{Op: "logs", Name: "--all"},
		{Op: "service", Name: "zfs-load-module.service", Action: "restart"},
		{Op: "service", Name: "ssh.service", Action: "stop;reboot"},
		{Op: "plugin", Name: "verify", Action: "enable"},
	} {
		if _, e := manage(ctx, runner, req); e == nil {
			t.Fatal(req)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatal("rejected requests spawned commands")
	}
	_, e := manage(ctx, runner, Request{Op: "service", Name: "ssh.service", Action: "restart"})
	if e != nil || !reflect.DeepEqual(runner.calls, [][]string{{systemctl, "restart", "ssh.service"}}) {
		t.Fatal(runner.calls, e)
	}
}
func TestInventorySafety(t *testing.T) {
	r := &recorder{data: `{"blockdevices":[
 {"kname":"sda","type":"disk","ro":false,"rm":false,"size":2000000000,"serial":"a","children":[{"mountpoints":[null,"/"]}]},
 {"kname":"sdb","type":"disk","ro":false,"rm":false,"fstype":"LVM2_member"},
 {"kname":"sdc","type":"disk","ro":true,"rm":null},
 {"kname":"nvme0n1","type":"disk","pttype":"gpt"},
 {"kname":"dm-0","type":"lvm"}
 ]}`}
	disks, e := readDisks(context.Background(), r)
	if e != nil || len(disks) != 4 || !slices.Contains(disks[0].Mounts, "/") {
		t.Fatal(disks, e)
	}
	for _, d := range disks {
		if d.Blocked == "" {
			t.Fatal(d)
		}
	}
	for _, raw := range []string{"", "{}", `{"signatures":[{}]}`, `{"signatures":null}`} {
		r.data = raw
		if noSignatures(context.Background(), r, "/dev/sda") == nil {
			t.Fatal(raw)
		}
	}
	r.data = `{"signatures":[]}`
	if e = noSignatures(context.Background(), r, "test"); e != nil {
		t.Fatal(e)
	}
	f, e := os.CreateTemp(t.TempDir(), "sparse")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = f.Truncate(1 << 30); e != nil {
		t.Fatal(e)
	}
	if e = sampleBlank(f, 1<<30); e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteAt([]byte("x"), (1<<30)-20); e != nil {
		t.Fatal(e)
	}
	if sampleBlank(f, 1<<30) == nil {
		t.Fatal("accepted non-empty disk")
	}
	mountLine := "28 1 9:1 / /srv/zslm-nas/test rw,nosuid,nodev,noexec - ext4 /dev/md1 rw"
	if num, ok := parseMounts(mountLine, "/srv/zslm-nas/test"); !ok || num != "9:1" {
		t.Fatal(num)
	}
	for _, s := range []string{"nosuid", "nodev", "noexec", "ext4"} {
		if num, ok := parseMounts(strings.ReplaceAll(mountLine, s, ""), "/srv/zslm-nas/test"); !ok || num != "" {
			t.Fatal(s)
		}
	}
}
func TestDomainAndISO(t *testing.T) {
	data := make([]byte, 65536)
	copy(data[32769:], "CD001")
	v := VM{Name: "lab", CPUs: 2, Memory: 2048, Disks: []VMDisk{{Slot: 1, Size: 20, Bus: "virtio", Pool: "local", Format: "raw", Cache: "none"}}, NIC: "virtio", Video: "vga", CPUModel: "default", Engine: "qemu", SHA256: secure.Digest(string(data)), UUID: newID()}
	dir := t.TempDir()
	if got, e := saveISO(filepath.Join(dir, "boot.iso"), bytes.NewReader(data), int64(len(data))); e != nil || got != v.SHA256 {
		t.Fatal(e, got)
	}
	if st, e := os.Lstat(filepath.Join(dir, "boot.iso")); e != nil || st.Mode().Perm() != 0400 {
		t.Fatal("ISO must be private", e)
	}
	if _, e := saveISO(filepath.Join(dir, "changed.iso"), bytes.NewReader(append(data, 'x')), int64(len(data))); e == nil {
		t.Fatal("accepted changed ISO size")
	}
	if _, e := saveISO(filepath.Join(dir, "bad.iso"), bytes.NewReader(make([]byte, len(data))), int64(len(data))); e == nil {
		t.Fatal("accepted invalid ISO")
	}
	doc, e := domainXML(v, dir, "/srv/zslm-nas")
	if e != nil {
		t.Fatal(e)
	}
	var dom struct {
		Name string `xml:"name"`
	}
	if e = xml.Unmarshal([]byte(doc), &dom); e != nil || dom.Name != "zslmnas-lab" || strings.Contains(doc, "<interface") || !strings.Contains(doc, `listen type="socket"`) {
		t.Fatal(doc, e)
	}
	raw := `<domain><uuid>` + v.UUID + `</uuid><devices><graphics type="vnc"><listen type="socket" socket="/var/lib/libvirt/qemu/domain-1-zslmnas-lab/vnc.sock"/></graphics></devices></domain>`
	if _, e = vncSocket(raw, v); e != nil {
		t.Fatal(e)
	}
	if _, e = vncSocket(strings.Replace(raw, "vnc.sock", "../vnc.sock", 1), v); e == nil {
		t.Fatal("unsafe path")
	}
	v.Name = "foo</name>"
	if _, e = domainXML(v, dir, "/srv/zslm-nas"); e == nil {
		t.Fatal("XML injection")
	}
}

type consoleDemo struct{ *Demo }

func (consoleDemo) Console(context.Context, string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		b.Write([]byte("RFB 003.008\n"))
		io.Copy(b, b)
	}()
	return a, nil
}
func TestAgentIPC(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "test.sock")
	machine := consoleDemo{NewDemo(dir)}
	server, l, e := local.Listen(sock, -1, 0600, Handler(machine, os.Getuid()))
	if e != nil {
		t.Fatal(e)
	}
	go server.Serve(l)
	defer server.Close()
	c := NewClient(sock)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	r, e := c.Do(ctx, Request{Op: "plan", Name: "store", Disks: []string{"sdc", "sdd"}, Level: "1", Owner: "a"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.Do(ctx, Request{Op: "commit", Token: r.Plan.Token, Confirm: r.Plan.Phrase, Owner: "a"}); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dir, "store/data")); e != nil {
		t.Fatal(e)
	}
	conn, e := c.Console(ctx, "example")
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 12)
	if _, e = io.ReadFull(conn, b); e != nil || string(b) != "RFB 003.008\n" {
		t.Fatal(e, b)
	}
	if _, e = conn.Write(b); e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadFull(conn, b); e != nil || string(b) != "RFB 003.008\n" {
		t.Fatal(e, b)
	}
	sock2 := filepath.Join(dir, "denied.sock")
	server2, l2, e := local.Listen(sock2, -1, 0600, Handler(machine, os.Getuid()+1))
	if e != nil {
		t.Fatal(e)
	}
	go server2.Serve(l2)
	defer server2.Close()
	if _, e = NewClient(sock2).Do(ctx, Request{Op: "inventory"}); e == nil {
		t.Fatal("peer check")
	}
}

func TestLastResortMountRefused(t *testing.T) {
	v := Volume{Name: "qa", Level: "1", UUID: "f3420812-fe28-48bc-bea8-7e32ae6328e5", Disks: make([]Disk, 2), Stage: "ready"}
	a := Array{Level: "raid1", UUID: v.UUID, State: "clean", Disks: []string{"vdc", "vdd"}, Size: 1 << 30, Sync: "idle"}
	if e := mountCandidate(v, a); e != nil {
		t.Fatal(e)
	}
	a.Disks = a.Disks[:1]
	a.State = "read-auto"
	a.Degraded = 1
	if e := mountCandidate(v, a); e == nil {
		t.Fatal("missing member accepted")
	}
	a.Disks = append(a.Disks, "vde")
	if e := mountCandidate(v, a); e == nil {
		t.Fatal("degraded accepted")
	}
	a.Degraded = 0
	a.State = "inactive"
	if e := mountCandidate(v, a); e == nil {
		t.Fatal("inactive accepted")
	}
}

func TestPowerLostAcknowledgement(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "host.sock")
	c := NewClient(sock)
	req := Request{Op: "power", Action: "reboot", Confirm: "REBOOT"}
	if _, err := c.Do(t.Context(), req); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrPowerUnconfirmed) {
		t.Fatal("failed to connect is a definite pre-dispatch error", err)
	}
	var commands atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
			return
		}
		switch commands.Add(1) {
		case 1:
			http.Error(w, "maintenance running", 400)
		case 2:
			panic(http.ErrAbortHandler)
		case 3:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{"))
		default:
			t.Error("unexpected automatic retry")
			http.Error(w, "unexpected request", 500)
		}
	})
	server, l, err := local.Listen(sock, -1, 0600, h)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(l)
	defer server.Close()
	if _, err = c.Do(t.Context(), req); err == nil || err.Error() != "maintenance running" {
		t.Fatal(err)
	}
	for range 2 {
		if _, err = c.Do(t.Context(), req); !errors.Is(err, ErrPowerUnconfirmed) {
			t.Fatal("lost reply", err)
		}
	}
	if commands.Load() != 3 {
		t.Fatal("command count", commands.Load())
	}
}
