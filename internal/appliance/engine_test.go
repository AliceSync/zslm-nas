package appliance

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type testMachine struct {
	*Engine
	calls  [][]string
	plan   string
	policy string
	stdin  string
	fail   string
}

func harness(t *testing.T) *testMachine {
	root := t.TempDir()
	m := &testMachine{Engine: &Engine{Dir: t.TempDir(), root: root}}
	m.run = func(_ context.Context, timeout time.Duration, input io.Reader, path string, args ...string) (string, error) {
		if !filepath.IsAbs(path) || timeout <= 0 {
			t.Fatalf("invalid call %s", path)
		}
		m.calls = append(m.calls, append([]string{path}, args...))
		if m.fail != "" && (strings.Contains(path, m.fail) || slices.Contains(args, m.fail)) {
			return "", errors.New("expected failure")
		}
		switch path {
		case getent:
			return "", errNoEntry
		case "/usr/sbin/sshd":
			return "permitrootlogin no\ndenyusers root\nallowgroups zslm-nas-admin", nil
		case "/usr/sbin/useradd":
			if !slices.Contains(args, noLogin) || !slices.Contains(args, "1970-01-02") {
				t.Fatal("account starts open")
			}
			return "", os.WriteFile(m.path("/etc/passwd"), []byte("rin:x:1100:1100:ZslmNAS-rin:/home/rin:/usr/sbin/nologin\n"), 0644)
		case "/usr/sbin/usermod":
			sh := "/bin/bash"
			if slices.Contains(args, "--lock") {
				sh = noLogin
			}
			return "", os.WriteFile(m.path("/etc/passwd"), []byte("rin:x:1100:1100:ZslmNAS-rin:/home/rin:"+sh+"\n"), 0644)
		case "/usr/sbin/chpasswd":
			b, _ := io.ReadAll(input)
			m.stdin = string(b)
		case "/usr/bin/dpkg-query":
			return "linux-image-amd64\tinstalled\t6.12\nfirmware-intel-graphics\tconfig-files\t2", nil
		case systemctl:
			return "inactive", nil
		case aptCache:
			if !slices.Contains(args, "Dir::Etc::sourcelist="+source) || !slices.Contains(args, "Dir::Etc::sourceparts=-") {
				t.Fatal("foreign cache")
			}
			if idx := slices.Index(args, "show"); idx >= 0 {
				var sizes strings.Builder
				for _, spec := range args[idx+1:] {
					name, version, _ := strings.Cut(spec, "=")
					sizes.WriteString("Package: " + name + "\nVersion: " + version + "\nInstalled-Size: 42\n\n")
				}
				return sizes.String(), nil
			}
			return m.policy, nil
		case aptGet:
			if !slices.Contains(args, "--no-remove") || !slices.Contains(args, "Dir::Etc::sourcelist="+source) || !slices.Contains(args, "Acquire::https::Verify-Peer=true") {
				t.Fatal("uncontrolled source")
			}
			if slices.Contains(args, "-s") {
				return m.plan, nil
			}
			if slices.Contains(args, "-y") {
				m.plan = ""
			}
		}
		return "", nil
	}
	for k, v := range map[string]string{source: Sources, "/etc/ssh/sshd_config": "# ZSLM NAS managed sshd v1\nPermitRootLogin no\n", "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n", "/proc/cpuinfo": "vendor_id: GenuineIntel", "/sys/bus/pci/devices/0000:00:0a.0/vendor": "0x10ec\n", "/sys/bus/pci/devices/0000:00:0a.0/class": "0x020000\n"} {
		if e := publicFile(m.path(k), []byte(v)); e != nil {
			t.Fatal(e)
		}
	}
	return m
}
func TestManagedAdminLifecycle(t *testing.T) {
	m := harness(t)
	long := strings.Repeat("x", 31)
	if len(Login(long)) > 31 || Login(long) == Login(long[:29]) || Login("root") != "" || Login("rin") != "rin" || Login("../evil") != "" {
		t.Fatal("login mapping")
	}
	r := Request{User: "rin", Action: "activate", Secret: "independent correct password"}
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), []byte(strings.Repeat("a", 32))...))
	for _, bad := range []string{"command=run " + key, "ssh-ed25519 AAA", key + "\n" + key, "ssh-rsa aaa"} {
		r.Key = bad
		if e := m.identity(t.Context(), r); e == nil || len(m.calls) != 0 {
			t.Error("unvalidated key", e)
		}
	}
	r.Key = key + " test comment"
	if err := m.identity(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	id, err := m.lookup("rin")
	if err != nil || !id.Enabled || id.Key != key || id.UID != 1100 || m.stdin != "rin:"+r.Secret+"\n" {
		t.Fatal(id, err)
	}
	for _, cmd := range m.calls {
		if strings.Contains(strings.Join(cmd, ","), r.Secret) {
			t.Fatal("plaintext password in argv")
		}
	}
	raw, _ := os.ReadFile(m.idFile("rin"))
	if strings.Contains(string(raw), r.Secret) {
		t.Fatal("password persisted")
	}
	if err = m.identity(t.Context(), Request{User: "rin", Action: "revoke"}); err != nil {
		t.Fatal(err)
	}
	if id, e := m.lookup("rin"); e != nil || id.Enabled || id.Key != "" {
		t.Error(id, e)
	}
	if _, e := os.Stat(m.path("/etc/zslm-nas/keys/rin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	if err = m.identity(t.Context(), r); err != nil {
		t.Fatal(err)
	}
}
func TestAdminRefusalBeforeModification(t *testing.T) {
	for _, x := range []string{"foreign", "root-policy", "password", "name"} {
		m := harness(t)
		req := Request{Action: "activate", User: "rin", Secret: "valid password value"}
		switch x {
		case "foreign":
			os.WriteFile(m.path("/etc/passwd"), []byte("rin:x:1000:1000::/home/rin:/bin/bash\n"), 0644)
		case "root-policy":
			os.WriteFile(m.path("/etc/ssh/sshd_config"), []byte("# ZSLM NAS managed sshd v1\nMatch all\nPermitRootLogin yes"), 0644)
		case "password":
			req.Secret = "abcde:11111111111"
		case "name":
			req.User = "root"
		}
		if e := m.identity(t.Context(), req); e == nil || len(m.calls) > 0 {
			t.Fatalf("unexpected modification %s", x)
		}
	}
}
func TestUpdatePlanningAndFirmware(t *testing.T) {
	m := harness(t)
	m.plan = "Reading ...\nInst systemd [257.1] (257.2 Debian:13.1/stable [amd64])\nInst linux-image-6.12 (6.12.2-1 Debian:13.1/stable [amd64])\n"
	for _, bad := range []string{"Inst ???", "Remv example", "Purg example"} {
		if _, err := parsePlan(bad); err == nil {
			t.Fatal(bad)
		}
	}
	l, e := parsePlan(m.plan)
	if e != nil || len(l) != 2 || l[0].From != "257.1" || l[0].To != "257.2" || l[1].From != "" {
		t.Fatal(l, e)
	}
	if e = m.enqueue(Request{Action: "driver", Driver: "arbitrary"}); e == nil {
		t.Error("unbounded package")
	}
	if e = m.enqueue(Request{Action: "upgrade"}); e != nil {
		t.Fatal(e)
	}
	if e = m.maintain(t.Context(), "manual"); e != nil {
		t.Fatal(e)
	}
	var report Report
	if e = secure.Load(m.file("updates.json"), &report); e != nil || report.Changed != 2 || report.Status != "ok" || report.Count != 0 || !report.Reboot {
		t.Fatal(report, e)
	}
	if e = m.maintain(t.Context(), "manual"); e == nil {
		t.Fatal("manual replay")
	}
	d := m.detect(t.Context())
	if d[0].Version != "6.12" || !d[1].Match || d[2].Match || !d[3].Match {
		t.Fatal(d)
	}
	os.WriteFile(m.path(source), []byte("deb http://unused.invalid trixie main\n"), 0644)
	if e = m.enqueue(Request{Action: "check"}); e == nil {
		t.Fatal("foreign source")
	}
}
func TestAutomaticCheckAndFailure(t *testing.T) {
	m := harness(t)
	m.plan = "Inst linux-image-amd64 [1] (2 Debian)"
	if e := m.maintain(t.Context(), "daily"); e != nil || len(m.calls) != 0 {
		t.Fatal("ran before enrollment")
	}
	if e := secure.Replace(m.file("enrolled"), []byte("1\n")); e != nil {
		t.Fatal(e)
	}
	if e := m.changeSettings(Settings{Mode: "notify"}); e != nil {
		t.Fatal(e)
	}
	if e := m.maintain(t.Context(), "daily"); e != nil {
		t.Fatal(e)
	}
	var report Report
	secure.Load(m.file("updates.json"), &report)
	if report.Count != 1 || report.Changed != 0 {
		t.Fatal(report)
	}
	m.calls = nil
	m.fail = "update"
	if e := m.maintain(t.Context(), "daily"); e == nil || len(m.calls) != 1 {
		t.Fatal("old metadata used after failure")
	}
}
func TestProxyTransaction(t *testing.T) {
	m := harness(t)
	if e := m.changeSettings(Settings{Mode: "auto", Proxy: "http://proxy.lan:8888"}); e != nil {
		t.Fatal(e)
	}
	cfg, e := m.settings()
	if e != nil || cfg.NetworkProfile().Proxy != "http://proxy.lan:8888" {
		t.Fatal(cfg, e)
	}
	aptPath := m.path("/etc/apt/apt.conf.d/90zslm-nas-proxy")
	expected, _ := os.ReadFile(aptPath)
	if !strings.Contains(string(expected), `Acquire::https::Proxy "http://proxy.lan:8888/";`) {
		t.Fatal(string(expected))
	}
	for _, bad := range []Settings{{Mode: "auto", Proxy: "http://a:1;touch"}, {Mode: "other"}, {Mode: "off", Drivers: []string{"unknown"}}} {
		if e = m.changeSettings(bad); e == nil {
			t.Fatal("unsafe config accepted")
		}
	}
	m.fail = "unset-environment"
	if e = m.changeSettings(Default()); e == nil {
		t.Fatal("lost proxy")
	}
	actual, _ := os.ReadFile(aptPath)
	if string(actual) != string(expected) {
		t.Fatal("rollback lost config")
	}
}

func TestInterruptedJobAndRetainedReboot(t *testing.T) {
	m := harness(t)
	r := Report{Status: "queued", Kind: "upgrade", Started: time.Now().Add(-time.Hour), BootID: bootID(), Reboot: true}
	if e := m.report(r); e != nil {
		t.Fatal(e)
	}
	if got, e := m.currentReport(t.Context()); e != nil || got.Status != "error" {
		t.Fatal(got, e)
	}
	if e := m.enqueue(Request{Action: "check"}); e != nil {
		t.Fatal(e)
	}
	if got, e := m.currentReport(t.Context()); e != nil || got.Status != "queued" || !got.Reboot {
		t.Fatal(got, e)
	}
	r.Status = "running"
	r.BootID = "previous"
	if e := m.report(r); e != nil {
		t.Fatal(e)
	}
	if got, e := m.currentReport(t.Context()); e != nil || got.Status != "error" {
		t.Fatal(got, e)
	}
}
func TestInstallerSources(t *testing.T) {
	b, e := os.ReadFile("../../scripts/install.sh")
	if e != nil || !strings.Contains(string(b), "<<'SOURCES'\n"+Sources+"SOURCES\n") {
		t.Fatal("installer source policy drift", e)
	}
	for _, required := range []string{"PermitRootLogin no", "AllowGroups zslm-nas-admin", "DenyUsers root", "AuthorizedKeysFile /etc/zslm-nas/keys/%u", "DisableForwarding yes", "visudo -cs", "sha256sum --check", "Acquire::https::Verify-Peer \"true\""} {
		if !strings.Contains(string(b), required) {
			t.Error("missing installer rule", required)
		}
	}
}

func TestPowerExcludesMaintenance(t *testing.T) {
	m := harness(t)
	if err := os.MkdirAll(m.path("/run/zslm-nas-agent"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := m.power(t.Context(), "reboot"); err == nil {
		t.Fatal("unenrolled reboot")
	}
	if err := os.WriteFile(m.file("enrolled"), []byte("yes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.power(t.Context(), "--force"); err == nil {
		t.Fatal("accepted unknown operation")
	}
	lock, e := m.exclusive()
	if e != nil {
		t.Fatal(e)
	}
	if e = m.power(t.Context(), "reboot"); e == nil {
		t.Fatal("interrupted active maintenance")
	}
	lock.Close()
	if e = m.report(Report{Status: "queued", BootID: bootID(), Started: time.Now()}); e != nil {
		t.Fatal(e)
	}
	if e = m.power(t.Context(), "reboot"); e == nil {
		t.Fatal("ignored queued job")
	}
	if e = m.report(Report{Status: "ok"}); e != nil {
		t.Fatal(e)
	}
	m.fail = "poweroff"
	if e = m.power(t.Context(), "poweroff"); e == nil || m.stopping() {
		t.Fatal("failed action blocked future jobs")
	}
	m.fail = ""
	if e = m.power(t.Context(), "reboot"); e != nil || !m.stopping() {
		t.Fatal("reboot request", e)
	}
	if !slices.Equal(m.calls[len(m.calls)-1], []string{systemctl, "--no-block", "reboot"}) {
		t.Fatal(m.calls)
	}
	n := len(m.calls)
	if m.enqueue(Request{Action: "check"}) == nil || m.maintain(t.Context(), "daily") != nil || len(m.calls) != n {
		t.Fatal("new update after accepted shutdown")
	}
}

func TestDashboardHealthDoesNotInstallOrScanPackages(t *testing.T) {
	m := harness(t)
	if e := os.WriteFile(m.file("enrolled"), []byte("1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.report(Report{Status: "ok", Count: 3}); e != nil {
		t.Fatal(e)
	}
	v, e := m.systemHealth(t.Context(), Status{Managed: true})
	if e != nil || !v.Enrolled || v.Report.Count != 3 || v.Timer != "inactive" || !v.RootLocked {
		t.Fatal(v, e)
	}
	for _, c := range m.calls {
		if c[0] == aptGet || c[0] == "/usr/bin/dpkg-query" {
			t.Fatal(c)
		}
	}
}

func TestHostFingerprint(t *testing.T) {
	m := harness(t)
	p := m.path("/etc/ssh/ssh_host_ed25519_key.pub")
	check := func(want string) {
		t.Helper()
		if got := m.hostFingerprint(); got != want {
			t.Errorf("fingerprint %q, expected %q", got, want)
		}
	}
	check("")
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh root@nas\n"
	for _, bad := range []string{"", "ssh-ed25519 YWJj", key + key, strings.Repeat(" ", 5000) + key} {
		if err := os.WriteFile(p, []byte(bad), 0644); err != nil {
			t.Fatal(err)
		}
		check("")
	}
	if err := os.WriteFile(p, []byte(key), 0644); err != nil {
		t.Fatal(err)
	}
	check("SHA256:TGIk2D1DFZBKmjWssB2+Qdiona/OUK1TSuWAAHMK+n0")
	if err := os.Chmod(p, 0664); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".other", p); err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestZFSImportPolicyBeforeUpgrade(t *testing.T) {
	m := harness(t)
	m.plan = "Inst zfsutils-linux (2.3.9-1 Debian:13.1/stable [amd64])\n"
	blocked := func() {
		t.Helper()
		if m.ZFSRestricted() {
			t.Fatal("accepted invalid local controls")
		}
		err := m.runUpdate(t.Context(), &Report{Kind: "upgrade"}, Default())
		if err == nil || !strings.Contains(err.Error(), "ZFS") || m.plan == "" {
			t.Fatalf("expected a refusal before package installation, got %v", err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	blocked()
	gen := m.path(zfsGenerator)
	must(os.MkdirAll(filepath.Dir(gen), 0755))
	must(os.Symlink("/dev/null", gen))
	path := ""
	for _, unit := range zfsUnits {
		blocked()
		path = m.path("/etc/systemd/system/" + unit + ".service.d/90-zslm-nas.conf")
		must(publicFile(path, []byte(zfsCondition)))
	}
	must(os.Chmod(filepath.Dir(path), 0775))
	blocked()
	must(os.Chmod(filepath.Dir(path), 0755))
	must(os.Chmod(path, 0666))
	blocked()
	must(publicFile(path, []byte("[Unit]\n")))
	blocked()
	must(publicFile(path, []byte(zfsCondition)))
	must(os.Rename(path, path+".other"))
	must(os.Symlink(path+".other", path))
	blocked()
	must(os.Rename(path+".other", path))
	override := filepath.Join(filepath.Dir(path), "99-override.conf")
	must(publicFile(override, []byte("[Unit]\nConditionPathExists=\n")))
	blocked()
	must(os.Remove(override))
	must(os.Remove(gen))
	must(os.Symlink("/dev/zero", gen))
	blocked()
	must(os.Remove(gen))
	must(os.Symlink("/dev/null", gen))
	if !m.ZFSRestricted() {
		t.Fatal("valid controls not recognized")
	}
	job := Report{Kind: "upgrade"}
	must(m.runUpdate(t.Context(), &job, Default()))
	if m.plan != "" || job.Changed != 1 {
		t.Fatal("guarded upgrade did not run")
	}
}

func TestZFSPostInstallLoader(t *testing.T) {
	m := harness(t)
	ctx := t.Context()
	job := Report{Kind: "package-apply", Plan: &PackagePlan{Selection: Selection{Names: []string{"other"}}}}
	check := func(want string, commands int) {
		t.Helper()
		m.calls = nil
		job.zfsNote = ""
		if err := m.activateZFS(ctx, &job); err != nil || !strings.Contains(job.zfsNote, want) || len(m.calls) != commands {
			t.Fatalf("want %q, got %q, commands %v, error %v", want, job.zfsNote, m.calls, err)
		}
	}
	check("", 0)
	job.Plan.Selection.Names = []string{"zfs-dkms"}
	job.Kind = "package-plan"
	check("", 0)
	job.Kind = "package-apply"
	check("保护异常", 0)
	generator := m.path(zfsGenerator)
	if err := os.MkdirAll(filepath.Dir(generator), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", generator); err != nil {
		t.Fatal(err)
	}
	for _, unit := range zfsUnits {
		if err := publicFile(m.path("/etc/systemd/system/"+unit+".service.d/90-zslm-nas.conf"), []byte(zfsCondition)); err != nil {
			t.Fatal(err)
		}
	}
	check("未找到", 1)
	module := m.path("/sys/module/zfs")
	original := m.run
	activated := false
	m.run = func(ctx context.Context, timeout time.Duration, in io.Reader, bin string, args ...string) (string, error) {
		s, err := original(ctx, timeout, in, bin, args...)
		if err != nil {
			return s, err
		}
		switch bin {
		case "/usr/sbin/modinfo":
			if !slices.Equal(args, []string{"-F", "filename", "zfs"}) {
				t.Fatalf("bad module probe: %v", args)
			}
			return "/lib/modules/test/updates/dkms/zfs.ko.xz", nil
		case systemctl:
			if !slices.Equal(args, []string{"start", "zfs-load-module.service"}) {
				t.Fatalf("unexpected unit command: %v", args)
			}
			if activated {
				err = os.MkdirAll(module, 0755)
			}
		default:
			t.Fatalf("unexpected command %q", bin)
		}
		return s, err
	}
	m.fail = systemctl
	check("未确认加载", 2)
	m.fail = ""
	check("未确认加载", 2) // exit status alone is insufficient
	activated = true
	check("已加载", 2)
	check("", 0) // never reload an active module
}
