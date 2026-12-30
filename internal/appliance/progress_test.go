package appliance

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestMaintenanceProgressAndRedaction(t *testing.T) {
	m := harness(t)
	const item = "test_1%3a2.3+deb13u2_amd64.deb"
	files := plannedArchives("Reading package lists...\n'https://mirror.invalid/download' " + item + " 40 SHA256:123\n'https://mirror.invalid/two' extra_3_all.deb 60 xxx\n")
	if len(files) != 2 || plannedArchives("'url' ../file.deb 1 xxx") != nil {
		t.Fatal("unsafe archive")
	}
	cache := m.path("/var/cache/apt/archives")
	if e := os.MkdirAll(filepath.Join(cache, "partial"), 0700); e != nil {
		t.Fatal(e)
	}
	write := func(file string, n int) {
		if e := os.WriteFile(filepath.Join(cache, file), make([]byte, n), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("partial/"+item, 20)
	write(item, 15)
	write("extra_3_all.deb", 55)
	job := &Report{Progress: Progress{ID: secure.Random(16), Phase: "download"}}
	p := aptProgress{engine: m.Engine, job: job, archives: files}
	if e := p.tick(time.Now(), true); e != nil {
		t.Fatal(e)
	}
	if job.Percent == nil || *job.Percent != 75 || job.Total != 100 || job.Bytes != 75 {
		t.Fatal(job)
	}
	job.Phase = "install"
	p.line("pmstatus:libext2fs2:62.5:Unpacking libext2fs2", true)
	for _, line := range []string{"pmstatus:bad:NaN:yes", "pmstatus:test:101:err", "dlstatus:foo:0:invalid"} {
		p.line(line, true)
	}
	if *job.Percent != 62.5 || !strings.Contains(job.Current, "Unpacking") {
		t.Fatal(job)
	}
	l := lines{p: &p}
	for _, line := range []string{"Get:1 https://private.invalid/innocent direct\n", "E: https://acct:sensitive@lan/my\n", "W: SECRET=sensitive\n", "W: Authorization: Basic sensitive\n", "unhandled sensitive\n", "E: " + strings.Repeat("a", 3000) + "sensitive\n", "W: could not reach https://private.invalid/path?q=sensitive\n"} {
		for i := range line {
			l.Write([]byte{line[i]})
		}
	}
	log := strings.Join(job.Details, "\n")
	if strings.Contains(log, "sensitive") || strings.Contains(log, "private.invalid") || !strings.Contains(log, "Get:1 [URL]") {
		t.Fatal(log)
	}
	for i := range 400 {
		job.add(strings.Repeat("x", i))
	}
	if len(job.Details) != detailLimit {
		t.Fatal("log not bounded")
	}
}
func TestCancelTicketAndNoChanges(t *testing.T) {
	m := harness(t)
	m.policy = "nano:\n  Installed: 2\n  Candidate: 2\n"
	req := Request{Action: "package-plan", Selection: Selection{Names: []string{"nano"}}, Owner: secure.Random(32)}
	if e := m.enqueue(req); e != nil {
		t.Fatal(e)
	}
	r, e := m.currentReport(t.Context())
	if e != nil || !secure.Hex(r.ID, 16) {
		t.Fatal(r, e)
	}
	if _, e = m.stopJob(t.Context(), secure.Random(16)); !errors.Is(e, errStopTooLate) {
		t.Fatal(e)
	}
	if _, e = m.stopJob(t.Context(), r.ID); e != nil {
		t.Fatal(e)
	}
	if e = m.maintain(t.Context(), "manual"); e != nil {
		t.Fatal(e)
	}
	stopped, e := m.currentReport(t.Context())
	if e != nil || stopped.Status != "stopped" || stopped.Stopping {
		t.Fatal(stopped, e)
	}
	if _, e = m.stopJob(t.Context(), r.ID); !errors.Is(e, errStopTooLate) {
		t.Fatal(e)
	}
	if e = m.enqueue(req); e != nil {
		t.Fatal(e)
	}
	if e = m.maintain(t.Context(), "manual"); e != nil {
		t.Fatal(e)
	}
	done, e := m.currentReport(t.Context())
	if e != nil || done.Status != "ok" || done.ID == r.ID || done.Plan != nil || !strings.Contains(done.Message, "无需安装") {
		t.Fatal(done, e)
	}
	history, e := m.reports()
	if e != nil || len(history) != 2 || history[0].ID != done.ID || history[1].Status != "stopped" || history[0].Plan != nil {
		t.Fatal(history, e)
	}
}

// Exercise the production stop path with a private process group. The shell
// stands in for APT, the foreground child for its package maintainer. No
// system APT state, package database or host process is used by this test.
func TestStopInstallationLetsMaintainerFinish(t *testing.T) {
	m := harness(t)
	id := secure.Random(16)
	job := &Report{Progress: Progress{ID: id, Phase: "install"}, Status: "running", Started: time.Now().UTC(), BootID: bootID()}
	if err := m.report(*job); err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
set -eu
test "$1" = -o
test "$2" = APT::Status-Fd=3
trap ': > apt-interrupted' INT
trap ': > hard-stop; exit 2' TERM
printf '%s\n' 'pmstatus:test:42:Setting up test' >&3
/bin/sh -ec '
  trap ": > child-interrupted; exit 3" INT TERM HUP
  : > ready
  n=0
  while [ ! -f release ]; do
    n=$((n+1))
    [ "$n" -lt 500 ] || exit 4
    sleep .03
  done
  : > finished
'
`
	path := m.file("fake-apt")
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path)
	cmd.Dir, cmd.Env = m.Dir, []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	p := &aptProgress{engine: m.Engine, job: job}
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		_, result = p.run(t.Context(), cmd, &sink{limit: 4096}, &sink{limit: 4096})
	}()
	release := func() {
		if err := os.WriteFile(m.file("release"), nil, 0600); err != nil {
			t.Error(err)
		}
	}
	defer func() {
		release()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("package worker did not exit")
		}
	}()
	exists := func(file string) bool {
		_, e := os.Stat(m.file(file))
		return e == nil
	}
	until := func(ready func() bool) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for !ready() {
			select {
			case <-done:
				t.Fatal("stopped before package step could finish", result)
			case <-deadline:
				t.Fatal("missing installation status")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	until(func() bool { return exists("ready") })
	if _, e := m.stopJob(t.Context(), id); e != nil {
		t.Fatal(e)
	}
	until(func() bool {
		var r Report
		return secure.LoadBounded(m.file("updates.json"), &r, 2<<20) == nil && r.ID == id && r.Stopping && strings.Contains(r.Message, "dpkg")
	})
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop was not acknowledged")
	}
	if !errors.Is(result, errStopped) || !exists("finished") || !exists("apt-interrupted") || exists("hard-stop") || exists("child-interrupted") {
		t.Fatal("installation was not interrupted at the APT boundary", result)
	}
	if job.Percent == nil || *job.Percent != 42 || !strings.Contains(strings.Join(job.Details, "\n"), "Setting up test") {
		t.Fatal("missing APT status descriptor output", job.Progress)
	}
}

func TestBoundedMaintenanceProxy(t *testing.T) {
	m := harness(t)
	for _, mode := range []string{"direct", "proxy", "broker"} {
		s := Default()
		s.Proxy = "http://proxy.example:8080"
		s.Network.APTDirect = mode == "direct"
		if mode == "broker" {
			s.Network.User = "user"
			s.Network.Password = "sensitive"
		}
		if e := secure.Save(m.file("system.json"), s); e != nil {
			t.Fatal(e)
		}
		_, e := m.apt(t.Context(), "update")
		if e != nil {
			t.Fatal(e)
		}
		call := m.calls[len(m.calls)-1]
		want := s.NetworkProfile().EnvironmentProxy() + "/"
		if mode == "direct" {
			want = "DIRECT"
		}
		if !slices.Contains(call, "Acquire::https::Proxy::deb.debian.org="+want) || !slices.Contains(call, "Acquire::https::Proxy::security.debian.org="+want) || strings.Contains(strings.Join(call, " "), "sensitive") {
			t.Fatal("incorrect proxy transport", mode)
		}
	}
}

func TestServiceActivityOnlyOwnUnit(t *testing.T) {
	m := harness(t)
	put := func(name, body string) {
		t.Helper()
		p := m.path(name)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, invalid := range []string{"/", "other", "/system.slice/ssh.service", "/test/../" + manualUnit} {
		put("/proc/self/cgroup", "0::"+invalid+"\n")
		if m.maintenanceGroup() != "" {
			t.Fatal("unrelated cgroup matched", invalid)
		}
	}
	for _, unit := range []string{manualUnit, "zslm-nas-maintain@daily.service"} {
		group := `/system.slice/system-zslm\x2dnas\x2dmaintain.slice/` + unit
		base := "/sys/fs/cgroup" + group
		put("/proc/self/cgroup", "0::"+group+"\n")
		put(base+"/cpu.stat", "usage_usec 3253000\nuser_usec 3243000\n")
		put(base+"/cgroup.procs", "43\n../51\n44\n45\n46\n47\n")
		put("/proc/43/comm", "sensitive-name")
		put("/proc/44/comm", "dpkg\n")
		put("/proc/45/comm", "gcc\n")
		put("/proc/46/comm", "dkms\n")
		p := aptProgress{group: m.maintenanceGroup(), engine: m.Engine, job: &Report{Progress: Progress{Phase: "install"}}}
		if p.group != m.path(base) {
			t.Fatal("service unrecognized", p.group)
		}
		start := time.Now().UTC()
		if !p.sampleService(start) || p.job.Worker != "dkms" || p.job.CPUMillis != 3253 || p.job.Percent != nil {
			t.Fatalf("%+v", p.job)
		}
		recent := p.job.Activity
		put(base+"/cpu.stat", "usage_usec 3260000\n")
		p.sampleService(start.Add(5 * time.Second))
		if !p.job.Activity.Equal(recent) {
			t.Fatal("idle worker reported activity")
		}
		put(base+"/cpu.stat", "usage_usec 4200000\n")
		p.sampleService(start.Add(10 * time.Second))
		if !p.job.Activity.After(recent) || p.job.CPUMillis != 4200 || len(p.job.Details) != 1 {
			t.Fatal("active worker metrics", p.job)
		}
		put("/proc/46/comm", "unknown")
		p.sampleService(start.Add(15 * time.Second))
		if p.job.Worker != "build" {
			t.Fatal("compiler", p.job)
		}
		put("/proc/45/comm", "update-initramf")
		p.sampleService(start.Add(20 * time.Second))
		if p.job.Worker != "initramfs" {
			t.Fatal("initramfs", p.job)
		}
		put(base+"/cgroup.procs", "43\n")
		p.sampleService(start.Add(25 * time.Second))
		if p.job.Worker != "" || strings.Contains(strings.Join(p.job.Details, " "), "sensitive-name") {
			t.Fatal("unexpected label", p.job)
		}
	}
}

func TestStatusMultiarchAndSampleJitter(t *testing.T) {
	m := harness(t)
	j := &Report{Progress: Progress{ID: secure.Random(16), Phase: "download"}}
	j.statusLine("pmstatus:libzfs6linux:amd64:57.2500:Unpacking libzfs6linux:amd64")
	if j.Percent == nil || *j.Percent != 57.25 || j.Current != "Unpacking libzfs6linux:amd64" {
		t.Fatal(j)
	}
	j.statusLine("pmstatus:bad:unsafe/path:91:Unpacking bad")
	if *j.Percent != 57.25 {
		t.Fatal("malformed progress")
	}
	item := "abc_1_amd64.deb"
	f := m.path("/var/cache/apt/archives/partial/" + item)
	if e := os.MkdirAll(filepath.Dir(f), 0700); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	p := &aptProgress{engine: m.Engine, job: j, archives: archives{item: 5000}, lastSample: now}
	for i := 1; i <= 4; i++ {
		if err := os.WriteFile(f, make([]byte, 900*min(i, 2)), 0600); err != nil {
			t.Fatal(err)
		}
		if err := p.tick(now.Add(time.Duration(i)*900*time.Millisecond), true); err != nil {
			t.Fatal(err)
		}
		if i == 2 && j.Rate != 1000 || i == 4 && j.Rate != 0 {
			t.Fatal("stale rate", i, j.Rate)
		}
	}
}
func TestLostServiceReconcilesOnceWithoutLosingNewerWork(t *testing.T) {
	m := harness(t)
	original := m.run
	state := "failed"
	m.run = func(ctx context.Context, tmo time.Duration, in io.Reader, cmd string, args ...string) (string, error) {
		if cmd == systemctl && slices.Contains(args, "--property=ActiveState") {
			return state, nil
		}
		if cmd == systemctl && slices.Contains(args, "--property=ExecMainStatus") {
			return "203", nil
		}
		return original(ctx, tmo, in, cmd, args...)
	}
	job := Report{Progress: Progress{ID: secure.Random(16)}, Status: "queued", Kind: "package-plan", Started: time.Now().UTC(), BootID: bootID(), Plan: &PackagePlan{ID: secure.Random(16)}}
	if err := m.report(job); err != nil {
		t.Fatal(err)
	}
	check := func(status string) Report {
		t.Helper()
		v, err := m.currentReport(t.Context())
		if err != nil || v.Status != status {
			t.Fatalf("%s %v %v", status, v, err)
		}
		return v
	}
	check("queued")
	job.Started = job.Started.Add(-15 * time.Second)
	if err := m.report(job); err != nil {
		t.Fatal(err)
	}
	state = "activating"
	check("queued")
	state = "failed"
	lock, err := m.exclusive()
	if err != nil {
		t.Fatal(err)
	}
	check("queued")
	lock.Close()
	failed := check("error")
	if failed.Plan != nil || failed.Finished == nil || !strings.Contains(strings.Join(failed.Details, " "), "ExecMainStatus=203") {
		t.Fatal(failed)
	}
	check("error")
	if err = m.enqueue(Request{Action: "check"}); err != nil {
		t.Fatal(err)
	}
	next := check("queued")
	if next.ID == failed.ID {
		t.Fatal("ticket reused")
	}
	history, err := m.reports()
	if err != nil || len(history) != 1 || history[0].ID != job.ID || history[0].Plan != nil {
		t.Fatal(history, err)
	}
	next.Started = next.Started.Add(-time.Hour)
	next.Status = "running"
	next.Latest = time.Now().UTC()
	if err = m.report(next); err != nil {
		t.Fatal(err)
	}
	check("running")
	next.Latest = next.Started
	if err = m.report(next); err != nil {
		t.Fatal(err)
	}
	if err = m.enqueue(Request{Action: "check"}); err != nil {
		t.Fatal(err)
	}
	history, err = m.reports()
	if err != nil || len(history) != 2 || history[0].ID != next.ID || history[0].Status != "error" {
		t.Fatal(history, err)
	}
}
