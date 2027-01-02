//go:build aptlab

package appliance

// Only tools/lab/smoke-storage.py --package-mirror or --zfs-mirror invokes this integration
// test, in a fresh QEMU guest with no external connections. Never in the NAS
// binary. Use real APT, dpkg, engine and report format. Only substitute the
// signed, local transport for the production network URLs.
import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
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
	web := os.Getenv("ZSLMNAS_APT_SUITE") == "web"
	m := New()
	if !web {
		m.Dir = t.TempDir()
	}
	if !m.trusted() {
		t.Fatal("signed Debian HTTPS policy missing")
	}
	const list = "/run/zslm-nas-apt-lab.list"
	var connects atomic.Int32
	var stall atomic.Bool
	if _, err := os.Stat("/run/zslm-nas-apt-lab/stall"); web && err == nil {
		stall.Store(true)
	}
	reached := make(chan struct{}, 1)
	files := http.FileServer(http.Dir("/var/tmp/zslm-nas-archive"))
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stall.Load() && strings.HasSuffix(r.URL.Path, ".deb") {
			if web {
				_ = secure.CreateOnce("/run/zslm-nas-apt-lab/blocked", []byte("waiting"))
			}
			select {
			case reached <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
			case <-time.After(30 * time.Second):
			}
			return
		}
		files.ServeHTTP(w, r)
	}))
	defer origin.Close()
	addr := strings.TrimPrefix(origin.URL, "https://")
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != addr {
			http.Error(w, "wrong lab target", 403)
			return
		}
		up, e := net.DialTimeout("tcp", addr, 5*time.Second)
		if e != nil {
			http.Error(w, "could not connect", 502)
			return
		}
		defer up.Close()
		down, buf, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer down.Close()
		connects.Add(1)
		io.WriteString(down, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(up, buf); _ = up.Close() }()
		_, _ = io.Copy(down, up)
	}))
	if web {
		proxy.Listener.Close()
		proxy.Listener, err = net.Listen("tcp4", "127.0.0.1:18091")
		if err != nil {
			t.Fatal(err)
		}
	}
	proxy.Start()
	defer proxy.Close()
	cert := "/run/zslm-nas-apt-lab.crt"
	if err := secure.CreateOnce(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw})); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cert)
	if err = os.Chmod(cert, 0644); err != nil {
		t.Fatal(err)
	}
	network := Default()
	network.Proxy = proxy.URL
	if web {
		settings, err := m.settings()
		if err != nil || settings.Proxy != proxy.URL || settings.Network.APTDirect {
			t.Fatal("web-configured laboratory proxy not active")
		}
	} else if err = secure.Save(m.file("system.json"), network); err != nil {
		t.Fatal(err)
	}
	prefix := "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg by-hash=no] " + origin.URL + "/ "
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
			args = append([]string{"-o", "Acquire::Languages=none", "-o", "Acquire::https::CaInfo=" + cert, "-o", "Dpkg::Use-Pty=0"}, args...)
		case dpkg:
			if !web || !slices.Contains(args, "--remove") || args[len(args)-1] != "make" || args[len(args)-2] != "--remove" {
				t.Fatal("unexpected removal in package fixture")
			}
		case "/usr/bin/dpkg-query":
		case "/usr/sbin/modinfo":
			if !slices.Equal(args, []string{"-F", "filename", "zfs"}) {
				t.Fatal("unexpected kernel module probe")
			}
		case systemctl:
			if !slices.Equal(args, []string{"start", "zfs-load-module.service"}) {
				t.Fatal("unexpected service action")
			}
		default:
			t.Fatal("unexpected executable", cmd)
		}
		return execute(ctx, d, r, cmd, args...)
	}
	if web {
		// Enter the same manual service as the shipping CLI, including
		// exclusive lock, stop ticket, persisted report and audit history.
		if err = m.Maintain(t.Context(), "manual"); err != nil {
			t.Fatal(err)
		}
		status, e := m.currentReport(t.Context())
		if e != nil {
			t.Fatal(e)
		}
		if status.Operation == "remove" {
			if connects.Load() != 0 {
				t.Fatal("offline removal contacted the proxy")
			}
		} else if connects.Load() == 0 {
			t.Fatal("no APT request reached the web-configured proxy")
		}
		return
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
	if connects.Load() == 0 {
		t.Fatal("APT ignored the configured CONNECT proxy")
	}
	if len(names) == 1 {
		stall.Store(true)
		cancelJob := Report{Progress: Progress{ID: secure.Random(16)}, Kind: apply.Action, Status: "running", Plan: plan, Started: time.Now(), BootID: job.BootID}
		cid := cancelJob.ID
		ack := make(chan error, 1)
		go func() {
			select {
			case <-reached:
				_, err := m.stopJob(t.Context(), cid)
				ack <- err
			case <-time.After(55 * time.Second):
				ack <- errors.New("archive download not reached")
			}
		}()
		stopErr := m.runUpdate(t.Context(), &cancelJob, network)
		if !errors.Is(stopErr, errStopped) {
			t.Fatalf("cancel: %v %v", stopErr, cancelJob.Details)
		}
		if err = <-ack; err != nil {
			t.Fatal(err)
		}
		stall.Store(false)
		if installed()["make"] != "" {
			t.Fatal("canceled download installed make")
		}
		t.Log("stopped a real blocked APT download before installation")
	}
	conns := connects.Load()
	update := Report{Kind: apply.Action, Plan: plan, Started: time.Now(), BootID: job.BootID}
	if err = m.runUpdate(t.Context(), &update, network); err != nil {
		t.Fatal(err)
	}
	if connects.Load() <= conns || update.Total <= 0 || update.Bytes != update.Total || len(update.Details) < 3 {
		t.Fatalf("incomplete proxy/byte reporting: %d / %d bytes, %v", update.Bytes, update.Total, update.Details)
	}
	t.Log("verified CONNECT proxy, bytes and dpkg details", update.Bytes, len(update.Details))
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
