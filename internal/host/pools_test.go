package host

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
)

const statusSample = `
  pool: zslm_bay
 state: ONLINE
  scan: none requested
config:

        NAME           STATE     READ WRITE CKSUM
        zslm_bay       ONLINE       0     0     0
          mirror-0     ONLINE       0     0     0
            /dev/sdc1  ONLINE       0     0     0
            /dev/sdd1  ONLINE       0     0     0

errors: No known data errors
`

type zfsRunner struct{ pool, fs, status, properties, datasets string }

func (r zfsRunner) run(_ context.Context, _ time.Duration, _ io.Reader, cmd string, args ...string) ([]byte, error) {
	if args[len(args)-1] != "zslm_bay" {
		return nil, errIdentity
	}
	switch {
	case cmd == zpool && args[0] == "status":
		return []byte(r.status), nil
	case cmd == zpool && args[0] == "get":
		return []byte(r.pool), nil
	case cmd == zfs && args[0] == "list":
		if slices.Equal(args, []string{"list", "-H", "-r", "-t", "filesystem,volume", "-o", "name", "zslm_bay"}) {
			return []byte(strings.Split(r.datasets, "\nzslm_bay@")[0]), nil
		}
		if !slices.Equal(args, []string{"list", "-H", "-r", "-t", "all", "-o", "name", "zslm_bay"}) {
			return nil, os.ErrPermission
		}
		return []byte(r.datasets), nil
	case cmd == zfs && args[0] == "get" && slices.Contains(args, "guid"):
		return []byte(r.fs), nil
	case cmd == zfs && args[0] == "get":
		return []byte(r.properties), nil
	}
	return nil, os.ErrPermission
}

func TestPoolIdentityAndTopology(t *testing.T) {
	v := Volume{Name: "bay", Level: "zfs-mirror", UUID: "1780", FSID: "1999", Disks: NewDemo(t.TempDir()).disks[2:4]}
	args, e := zfsArgs(v)
	if e != nil || slices.Contains(args, "-f") || strings.Join(args, " ") != "create -o cachefile=none -o ashift=12 -O mountpoint=legacy -O atime=off -O compression=lz4 -O devices=off -O exec=off -O setuid=off zslm_bay mirror /dev/sdc /dev/sdd" {
		t.Fatal(args, e)
	}
	if zfsPartition("nvme1n1") != "nvme1n1p1" || zfsPartition("sdd") != "sdd1" {
		t.Fatal("unsafe partition")
	}
	if _, ok := zfsStatus(statusSample, v, v.Disks); !ok {
		t.Fatal("valid topology rejected")
	}
	for _, bad := range [][2]string{{"mirror-0", "raidz1-0"}, {"sdd1", "sdc1"}, {"sdc1", "sdc2"}, {"sdc1", "sda1"}, {"state: ONLINE", "state: DEGRADED"}, {"ONLINE       0", "ONLINE       1"}, {"errors: No known data errors", "errors: 1 data errors"}, {"errors: No known data errors", ""}, {"config:", ""}, {"mirror-0", "logs"}, {"zslm_bay", "foreign"}, {"ONLINE", "FAULTED"}} {
		if _, ok := zfsStatus(strings.ReplaceAll(statusSample, bad[0], bad[1]), v, v.Disks); ok {
			t.Error("accepted", bad)
		}
	}
	for _, id := range []string{"-1", "0", "0012", "18446744073709551616", "1/2", "+12", ""} {
		if guid(id) {
			t.Error("invalid GUID", id)
		}
	}
	r := zfsRunner{pool: v.UUID, fs: v.FSID, status: statusSample, properties: "devices\toff\nsetuid\toff\nexec\toff\nmountpoint\tlegacy\n"}
	for _, edit := range []string{"", "dataset", "pool", "uid", "missing", "status"} {
		fake := r
		switch edit {
		case "pool":
			fake.pool = "5"
		case "dataset":
			fake.fs = "52"
		case "uid":
			fake.properties = strings.ReplaceAll(fake.properties, "setuid\toff", "setuid\ton")
		case "missing":
			fake.properties = ""
		case "status":
			fake.status = ""
		}
		m := Machine{r: fake}
		_, err := m.zfsCheck(t.Context(), v, v.Disks)
		if (err == nil) != (edit == "") {
			t.Errorf("alteration %s: %v", edit, err)
		}
	}
	if err := backendAvailable("zfs-mirror", Features{ZFS: true, ZFSBlocked: true}); err == nil || !strings.Contains(err.Error(), "自动导入") {
		t.Fatal("ignored missing import controls", err)
	}
	if backendAvailable("zfs", Features{RAID: true}) == nil || backendAvailable("single", Features{Single: true}) != nil || backendAvailable("0", Features{RAID: true}) != nil || backendAvailable("99", Features{RAID: true}) == nil {
		t.Fatal("unsupported backend")
	}
}

func TestZFSResilverAndRetirementChecks(t *testing.T) {
	v := Volume{Name: "bay", Level: "zfs-mirror", UUID: "1780", FSID: "1999", Disks: NewDemo(t.TempDir()).disks[2:4]}
	for _, tc := range []struct {
		scan, extra     string
		publish, retire bool
	}{
		{"none requested", "", true, true},
		{"resilver in progress since 2026", "", false, false},
		{"resilvered 23M in 00:00:02 with 0 errors", "", true, true},
		{"scrub in progress since 2026", "", true, false},
		{"scrub paused since 2026", "", true, false},
		{"none requested", "zslm_bay/media", true, false},
		{"none requested", "zslm_bay@daily", true, false},
	} {
		r := zfsRunner{pool: v.UUID, fs: v.FSID, properties: "devices\toff\nsetuid\toff\nexec\toff\nmountpoint\tlegacy\n",
			status: strings.Replace(statusSample, "none requested", tc.scan, 1), datasets: "zslm_bay\n" + tc.extra}
		m := Machine{r: r}
		_, err := m.zfsCheck(t.Context(), v, v.Disks)
		if (err == nil) != tc.publish {
			t.Errorf("publish %#v: %v", tc, err)
		}
		if err := m.zfsIdle(t.Context(), v, v.Disks, true); (err == nil) != (tc.retire || tc.extra == "zslm_bay@daily") {
			t.Errorf("export %#v: %v", tc, err)
		}
		if err := m.zfsCanRetire(t.Context(), v, v.Disks); (err == nil) != tc.retire {
			t.Errorf("retire %#v: %v", tc, err)
		}
	}
	resilver := strings.Replace(statusSample, "0\n\nerrors:", "0 (resilvering)\n\nerrors:", 1)
	if state, ok := zfsStatus(resilver, v, v.Disks); ok || state != "RESILVERING" {
		t.Fatalf("accepted rebuilding member: %q %v", state, ok)
	}
}

func TestSourceAndHealthLock(t *testing.T) {
	const line = "82 30 0:45 / /srv/zslm-nas/bay rw,nosuid,nodev,noexec,relatime - zfs zslm_bay rw,xattr"
	for _, v := range []string{line, line + "\n" + line, strings.Replace(line, "/ /", "/sub /", 1), strings.Replace(line, "nodev", "dev", 1), strings.Replace(line, "zslm_bay", "other", 1), strings.Replace(line, "rw,", "ro,", 1)} {
		if sourceIn(v, "/srv/zslm-nas/bay", "zfs", "zslm_bay", false) != (v == line) {
			t.Error(v)
		}
	}
	d := NewDemo(t.TempDir())
	v := d.volumes[0]
	d.arrays[0].Size = 1 << 38
	if s := arrayRisk(v, d.arrays, d.disks); s != "" {
		t.Error(s)
	}
	d.arrays[0].Degraded = 1
	if s := arrayRisk(v, d.arrays, d.disks); !strings.Contains(s, "降级") {
		t.Error(s)
	}
	d.arrays[0].Degraded = 0
	d.disks[0].Serial = "replaced"
	if s := arrayRisk(v, d.arrays, d.disks); s == "" {
		t.Error("changed disk accepted")
	}
	registry := local.Registry(t.TempDir())
	flag := filepath.Join(string(registry), "ready-ocean")
	if err := os.WriteFile(flag, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	m := Machine{db: t.TempDir(), volumes: t.TempDir(), registry: registry}
	v.Mounted = false
	m.protect(t.Context(), v, "test")
	if _, e := os.Stat(flag); !os.IsNotExist(e) {
		t.Fatal("publication not revoked")
	}
	restarted := Machine{db: m.db}
	if restarted.protected(v.Name) != "test" {
		t.Fatal("guard did not persist")
	}
}

func TestSmartSamples(t *testing.T) {
	d := Disk{Name: "sdc", Serial: "SN", WWN: "WWN"}
	p := defaultHealth()
	for _, v := range []struct{ in, want string }{
		{`{}`, "unknown"}, {`{"smart_status":{"passed":true}}`, "ok"},
		{`{"smart_status":{"passed":false}}`, "failed"},
		{`{"smartctl":{"exit_status":8}}`, "failed"},
		{`{"smartctl":{"exit_status":2,"messages":[{"string":"Device is in Standby mode"}]}}`, "standby"},
		{`{"smart_status":{"passed":true},"temperature":{"current":55}}`, "warning"},
		{`{"ata_smart_attributes":{"table":[{"id":197,"raw":{"value":1}}]}}`, "warning"},
		{`{"nvme_smart_health_information_log":{"percentage_used":100}}`, "warning"},
		{`{"nvme_smart_health_information_log":{"critical_warning":1}}`, "failed"},
	} {
		got := smartReading(d, p, []byte(v.in), nil, time.Now())
		if got.State != v.want {
			t.Error(v.in, got)
		}
		if (smartRisk(Volume{Disks: []Disk{d}}, HealthReport{Readings: []Reading{got}}) != "") != (v.want == "failed") {
			t.Error("incorrect protection", got)
		}
		if smartRisk(Volume{Disks: []Disk{{Name: d.Name, Serial: "other"}}}, HealthReport{Readings: []Reading{got}}) != "" {
			t.Fatal("matched device name only")
		}
	}
	m := Machine{db: t.TempDir()}
	if m.healthReport(true).Policy != p {
		t.Fatal("defaults")
	}
	for _, bad := range []HealthPolicy{{-1, 50, false}, {169, 50, false}, {1, 29, false}, {1, 96, false}} {
		if m.healthSettings(&bad) == nil {
			t.Fatal(bad)
		}
	}
	p.Interval = 0
	if err := m.healthSettings(&p); err != nil {
		t.Fatal(err)
	}
	if err := m.beginHealth(t.Context(), false); err != nil || m.healthReport(true).Running {
		t.Fatal("disabled scan started", err)
	}
	m.health.scan.Lock()
	if m.healthSettings(&p) == nil {
		t.Error("concurrent update accepted")
	}
	m.health.scan.Unlock()
	restarted := Machine{db: m.db}
	if restarted.healthReport(false).Policy != p {
		t.Fatal("lost setting")
	}
}

func TestRemovalOneUseAndFiles(t *testing.T) {
	d := NewDemo(t.TempDir())
	v := d.volumes[0]
	var plans removals
	now := time.Now()
	for _, edit := range []string{"", "owner", "name", "alias", "time", "fsid", "disk", "phrase"} {
		preview := Request{Op: "delete-plan", Owner: "alice", Name: v.Name}
		plan, err := plans.authorize(now, preview, v, v.Disks, "/dev/md0")
		if err != nil {
			t.Fatal(err)
		}
		req := Request{Op: "delete", Owner: "alice", Name: v.Name, Token: plan.Token, Confirm: plan.Phrase}
		volume, dev, at, current := v, "/dev/md0", now, slices.Clone(v.Disks)
		switch edit {
		case "owner":
			req.Owner = "bob"
		case "name":
			req.Name = "new"
			volume.Name = "new"
		case "alias":
			dev = "/dev/md1"
		case "time":
			at = now.Add(2 * time.Minute)
		case "fsid":
			volume.FSID = "new"
		case "disk":
			current[0].Sequence = "11"
		case "phrase":
			req.Confirm += "!"
		}
		if _, e := plans.authorize(at, req, volume, current, dev); (e == nil) != (edit == "") {
			t.Error(edit, e)
		}
		if _, e := plans.authorize(now, req, v, v.Disks, "/dev/md0"); !errors.Is(e, errPlan) {
			t.Error("replay")
		}
	}
	base := t.TempDir()
	for _, name := range []string{"data/.zslmnas-staging", "data/.zslmnas-trash", "lost+found", "app-data/sample/sub/initial"} {
		if err := os.MkdirAll(filepath.Join(base, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if e := emptyContents(base); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"data/file", "data/.zslmnas-staging/partial", "data/.zslmnas-trash/record", "lost+found/rec", "app-data/sample/sub/initial/state", "other"} {
		path := filepath.Join(base, name)
		if e := os.WriteFile(path, []byte("keep"), 0600); e != nil {
			t.Fatal(e)
		}
		if e := emptyContents(base); e == nil {
			t.Error("non-empty", name)
		}
		if e := os.Remove(path); e != nil {
			t.Fatal(e)
		}
	}
	id := "12345678-1234-5678-1234-567812345678"
	md := "MD_UUID=12345678:12345678:12345678:12345678"
	if !mdSignature(md, id) || mdSignature(md+"\n"+md, id) || mdSignature(md+"00", id) || mdSignature("", id) {
		t.Fatal("MD UUID verification")
	}
}

func TestPatientDiskMonitoring(t *testing.T) {
	runner := &recorder{data: `{"blockdevices":[]}`}
	if _, err := diskInventory(t.Context(), runner, true); err != nil || !slices.Contains(runner.calls[0], "udev,none") {
		t.Fatal("background probe", err, runner.calls)
	}
	if _, err := readDisks(t.Context(), runner); err != nil || slices.Contains(runner.calls[1], "udev,none") {
		t.Fatal("full probe", err, runner.calls)
	}
	vol := Volume{Disks: []Disk{{Serial: "a"}}}
	prior := []Reading{{Name: "sda", Serial: "a", State: "failed"}}
	for _, state := range []string{"standby", "unknown", "warning", "ok"} {
		if r := trackFailure(Reading{Name: "sda", Serial: "b", State: state}, prior); r.Unresolved {
			t.Fatal("reused device name")
		}
		prior = []Reading{trackFailure(Reading{Name: "sdb", Serial: "a", State: state}, prior)}
		if (smartRisk(vol, HealthReport{Readings: prior}) != "") != (state != "ok") {
			t.Errorf("retained failure mismatch: %+v", prior)
		}
	}
}

func TestInitialSyncAndLiveMDStates(t *testing.T) {
	d := NewDemo(t.TempDir())
	v := d.volumes[0]
	a := d.arrays[0]
	a.Size, a.Sync, a.State = 1<<38, "resync", "active"
	v.Stage = "syncing"
	if mountCandidate(v, a) == nil {
		t.Fatal("published before first sync")
	}
	a.Sync = "idle"
	if err := mountCandidate(v, a); err != nil {
		t.Fatal(err)
	}
	a.State = "write-pending"
	if mountCandidate(v, a) == nil {
		t.Fatal("started a new mount during a pending write")
	}
	v.Stage = "ready"
	m := &Machine{}
	now := time.Now()
	risk := func(seconds int) string {
		return m.liveArrayRisk(v, []Array{a}, d.disks, now.Add(time.Duration(seconds)*time.Second))
	}
	if risk(0) != "" || risk(15) != "" {
		t.Fatal("transiently blocked write caused withdrawal")
	}
	a.State = "active"
	if risk(30) != "" || len(m.pendingWrites) != 0 {
		t.Fatal("did not discard transient observation")
	}
	a.State = "write-pending"
	if risk(45) != "" || risk(90) != "" || risk(105) == "" {
		t.Fatal("missed prolonged metadata wait")
	}
	a.Degraded = 1
	if risk(106) == "" {
		t.Fatal("failed to detect degradation during write wait")
	}
	a.Degraded = 0
	d.disks[0].Serial = "other"
	if risk(107) == "" {
		t.Fatal("failed to detect changed member during write wait")
	}
}

func TestUnpluggedSMARTFault(t *testing.T) {
	v := Volume{Disks: []Disk{{Serial: "old", WWN: "wwn-1"}}}
	before := []Reading{{Serial: "old", WWN: "wwn-1", Name: "sda", State: "failed"}, {Serial: "other", Name: "sdb", State: "ok"}}
	now := []Reading{{Name: "sda", Serial: "new", WWN: "wwn-2", State: "ok"}}
	missing := absentFaults(before, now)
	for range 300 {
		missing = absentFaults(missing, now)
	}
	if len(missing) != 1 || missing[0].Name != "" || smartRisk(v, HealthReport{Absent: missing}) == "" {
		t.Fatal(missing)
	}
	if smartRisk(Volume{Disks: []Disk{{Serial: "new", WWN: "wwn-2"}}}, HealthReport{Absent: missing}) != "" {
		t.Fatal("wrong disk")
	}
	back := Reading{Name: "sdc", Serial: "old", WWN: "wwn-1", State: "standby"}
	back = trackFailure(back, missing)
	if !back.Unresolved || len(absentFaults(missing, []Reading{back})) != 0 {
		t.Fatal(back)
	}
	ok := Reading{Name: "sdc", Serial: "old", WWN: "wwn-1", State: "ok"}
	rep := HealthReport{Readings: []Reading{trackFailure(ok, missing)}, Absent: absentFaults(missing, []Reading{ok})}
	if smartRisk(v, rep) != "" {
		t.Fatal("healthy recheck did not resolve failure")
	}
}
