//go:build aptlab

package appliance

// Only tools/lab/smoke-storage.py --package-mirror or --zfs-mirror invokes this integration
// test, in a fresh QEMU guest with no external connections. Never in the NAS
// binary. Use real APT, dpkg, engine and report format. Only substitute the
// signed, local transport for the production network URLs.
import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestSignedGuestPackage(t *testing.T) {
	if os.Getenv("ZSLMNAS_GUEST_APT") != "disposable" {
		t.Skip("only the private disk lab runs this test")
	}
	serial, err := os.ReadFile("/sys/class/block/nvme0n1/device/serial")
	if err != nil || strings.TrimSpace(string(serial)) != "ZSLMNAS-QEMU-01" || !Enabled() || os.Geteuid() != 0 {
		t.Fatal("not the disposable NVMe appliance")
	}
	m := New()
	m.Dir = t.TempDir()
	if !m.trusted() {
		t.Fatal("signed Debian HTTPS policy missing")
	}
	const list = "/run/zslm-nas-apt-lab.list"
	const prefix = "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg by-hash=no] file:/var/tmp/zslm-nas-archive "
	var cfg strings.Builder
	for _, suite := range []string{"trixie", "trixie-updates", "trixie-security"} {
		cfg.WriteString(prefix + suite + " main contrib non-free-firmware\n")
	}
	if err := secure.CreateOnce(list, []byte(cfg.String())); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(list)
	m.run = func(ctx context.Context, d time.Duration, r io.Reader, cmd string, args ...string) (string, error) {
		switch cmd {
		case aptGet, aptCache:
			i := slices.Index(args, "Dir::Etc::sourcelist="+source)
			if i < 0 || !slices.Contains(args, "Dir::Etc::sourceparts=-") {
				t.Fatal("unrestricted APT invocation")
			}
			args[i] = "Dir::Etc::sourcelist=" + list
			args = append([]string{"-o", "Acquire::Languages=none", "-o", "Dpkg::Use-Pty=0"}, args...)
		case "/usr/bin/dpkg-query":
		default:
			t.Fatal("unexpected executable", cmd)
		}
		return execute(ctx, d, r, cmd, args...)
	}
	installed := func() map[string]string {
		pkgs, err := m.installedPackages(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return pkgs
	}
	names := []string{"make"}
	if os.Getenv("ZSLMNAS_APT_SUITE") == "zfs" {
		names = []string{"linux-headers-amd64", "zfs-dkms", "zfsutils-linux"}
		if !m.ZFSRestricted() {
			t.Fatal("missing ZFS import controls")
		}
	}
	before := installed()
	for _, name := range names {
		if before[name] != "" || before[name+":amd64"] != "" {
			t.Fatal("expected an unmodified guest", name)
		}
	}
	req := Request{Action: "package-plan", Selection: Selection{Names: names}, Owner: secure.Random(32)}
	p, err := newPackagePlan(req)
	if err != nil {
		t.Fatal(err)
	}
	job := Report{Kind: req.Action, Started: time.Now(), BootID: bootID(), Plan: p}
	if err = m.runUpdate(t.Context(), &job, Default()); err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) < len(names) || len(names) == 1 && len(p.Changes) != 1 {
		t.Fatal("unexpected preview", len(p.Changes))
	}
	planned := map[string]string{}
	query := installed()
	for _, pkg := range p.Changes {
		planned[strings.TrimSuffix(pkg.Name, ":amd64")] = pkg.To
	}
	for _, name := range names {
		if planned[name] == "" || query[name] != "" || query[name+":amd64"] != "" {
			t.Fatal("incomplete or mutating preview", name)
		}
	}
	job.Status = "ok"
	apply := Request{Action: "package-apply", Owner: secure.Random(32), PlanID: p.ID}
	if _, err = job.applyPlan(apply, time.Now()); !errors.Is(err, errChangedPlan) {
		t.Fatal("accepted wrong session")
	}
	apply.Owner = req.Owner
	plan, err := job.applyPlan(apply, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Log("verified signed metadata, real APT preview and session binding", names, len(p.Changes), "changes")
	update := Report{Kind: apply.Action, Plan: plan, Started: time.Now(), BootID: job.BootID}
	if err = m.runUpdate(t.Context(), &update, Default()); err != nil {
		t.Fatal(err)
	}
	if update.Changed != len(p.Changes) {
		t.Fatal("installed package count did not match preview")
	}
	after := installed()
	for name, version := range planned {
		if version == "" || after[name] != version && after[name+":amd64"] != version {
			t.Fatal("package did not match preview", name)
		}
	}
	t.Log("installed reviewed version, verified dpkg inventory and remaining upgrade plan")
}
