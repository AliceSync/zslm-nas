package appliance

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func networkHarness(t *testing.T) *testMachine {
	t.Helper()
	m := harness(t)
	for name, data := range map[string]string{
		"/etc/hosts":                            "127.0.0.1 localhost\n10.0.0.1 nas.lan\n",
		"/etc/nsswitch.conf":                    "passwd: files\nhosts: files resolve [!UNAVAIL=return] dns\n",
		"/run/systemd/resolve/stub-resolv.conf": "nameserver 127.0.0.53\n",
	} {
		if e := publicFile(m.path(name), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Symlink("../run/systemd/resolve/stub-resolv.conf", m.path("/etc/resolv.conf")); e != nil {
		t.Fatal(e)
	}
	return m
}
func advanced() Settings {
	v := Default()
	v.Proxy = "socks5://gw.test:1080"
	v.Network = netcfg.Profile{DNS: "doh", DoHProxy: true, Required: true, User: "user", Password: "do-not-print-this", Resolvers: []string{"https://dns.test/dns-query"}, Hosts: map[string][]string{"dns.test": {"192.0.2.12", "2001:db8::3"}, "gw.test": {"192.0.2.3"}}}
	return v
}
func TestInterfaceAndProxyTrialsAreExclusive(t *testing.T) {
	m := networkHarness(t)
	stage := func() error { return publicFile(m.path(LinkTrial), []byte("networkd trial\n")) }
	if err := m.StageInterface(context.Background(), stage); err != nil {
		t.Fatal(err)
	}
	if m.noTrial() == nil || m.configure(advanced(), true) == nil || m.StageInterface(context.Background(), stage) == nil {
		t.Fatal("overlap with interface trial")
	}
	if err := os.Remove(m.path(LinkTrial)); err != nil {
		t.Fatal(err)
	}
	if err := m.configure(advanced(), true); err != nil {
		t.Fatal(err)
	}
	if m.StageInterface(context.Background(), stage) == nil {
		t.Fatal("overlap with proxy trial")
	}
}
func TestNetworkTrial(t *testing.T) {
	m := networkHarness(t)
	v := advanced()
	if err := m.configure(v, true); err != nil {
		t.Fatal(err)
	}
	if err := m.noTrial(); err == nil {
		t.Fatal("maintenance allowed")
	}
	read := func(path string) string {
		b, e := os.ReadFile(m.path(path))
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	for _, path := range []string{"/etc/apt/apt.conf.d/90zslm-nas-proxy", "/etc/environment.d/90-zslm-nas-proxy.conf", "/etc/profile.d/zslm-nas-proxy.sh", "/etc/systemd/system.conf.d/90-zslm-nas-proxy.conf"} {
		text := read(path)
		if strings.Contains(text, v.Network.Password) || !strings.Contains(text, netcfg.BrokerURL) {
			t.Fatal(path, "credential exposure or broker missing")
		}
	}
	for _, name := range []string{"system.json", "netprofile.json", trialFile} {
		st, e := os.Lstat(m.file(name))
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("not private", name)
		}
	}
	if read("/etc/resolv.conf") != managedResolvers || !strings.Contains(read("/etc/nsswitch.conf"), nssLine) || !strings.Contains(read("/etc/hosts"), "192.0.2.12\tdns.test") || read("/run/systemd/resolve/stub-resolv.conf") != "nameserver 127.0.0.53\n" {
		t.Fatal("unexpected resolver state")
	}
	n, e := m.pending()
	if e != nil || n == nil {
		t.Fatal(e)
	}
	if e := m.finishTrial(secure.Random(16), true); e == nil {
		t.Fatal("stale confirmation accepted")
	}
	if e := m.configure(Default(), true); e == nil {
		t.Fatal("overlapping trial")
	}
	n.Until = time.Now().Unix() - 1
	if e := secure.Save(m.file(trialFile), n); e != nil {
		t.Fatal(e)
	}
	if e := m.rollback(false); e != nil {
		t.Fatal(e)
	}
	verify := func() {
		if target, e := os.Readlink(m.path("/etc/resolv.conf")); e != nil || target != "../run/systemd/resolve/stub-resolv.conf" {
			t.Fatal("link restoration", target, e)
		}
		if read("/etc/nsswitch.conf") != "passwd: files\nhosts: files resolve [!UNAVAIL=return] dns\n" || read("/etc/hosts") != "127.0.0.1 localhost\n10.0.0.1 nas.lan\n" {
			t.Fatal("hosts or nsswitch not restored")
		}
	}
	verify()
	if err := m.configure(v, true); err != nil {
		t.Fatal(err)
	}
	if e := m.rollback(true); e != nil {
		t.Fatal("agent restart rollback", e)
	}
	verify()
	if err := m.configure(v, true); err != nil {
		t.Fatal(err)
	}
	n, _ = m.pending()
	if e := m.finishTrial(n.ID, true); e != nil {
		t.Fatal(e)
	}
	if e := m.rollback(true); e != nil {
		t.Fatal(e)
	}
	if read("/etc/resolv.conf") != managedResolvers {
		t.Fatal("confirmed setting lost")
	}
	v.Network.Password = ""
	v.Network.Hosts["gw.test"] = []string{"192.0.2.14"}
	if err := m.configure(v, true); err == nil {
		t.Fatal("proxy password followed a changed bootstrap IP")
	}
	v.Proxy = "socks5://else.test:1080"
	v.Network.Hosts["else.test"] = []string{"192.0.2.15"}
	if err := m.configure(v, true); err == nil {
		t.Fatal("password could be sent to another endpoint")
	}
	if err := m.changeSettings(Default()); err != nil {
		t.Fatal(err)
	}
	verify()
}
func TestNetworkFailures(t *testing.T) {
	m := networkHarness(t)
	m.fail = "restart"
	if err := m.configure(advanced(), true); err == nil {
		t.Fatal("service was not ready")
	}
	if err := m.noTrial(); err != nil {
		t.Fatal(err)
	}
	m.fail = ""
	v := advanced()
	v.Network.Hosts["nas.lan"] = []string{"192.0.2.7"}
	if err := m.configure(v, true); err == nil {
		t.Fatal("overrode existing system mapping")
	}
	if err := m.noTrial(); err != nil {
		t.Fatal(err)
	}
	st, e := m.settings()
	if e != nil || st.Proxy != "" {
		t.Fatal("configuration not rolled back")
	}
}

func TestDedicatedAPTPersistence(t *testing.T) {
	m := networkHarness(t)
	cfg := Default()
	cfg.Network.Routes = map[string]netcfg.Route{netcfg.APT: {Mode: "custom", Proxy: "socks5://pkg.test:1080", User: "pkg", Password: "private-password"}}
	if e := m.configure(cfg, true); e != nil {
		t.Fatal(e)
	}
	n, e := m.pending()
	if e != nil || n == nil {
		t.Fatal(e)
	}
	if e = m.finishTrial(n.ID, true); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(m.path("/etc/apt/apt.conf.d/90zslm-nas-proxy"))
	if e != nil || !strings.Contains(string(b), netcfg.APTBrokerURL) || strings.Contains(string(b), "pkg") || strings.Contains(string(b), "private-password") {
		t.Fatal("apt dedicated route missing or exposed")
	}
	b, e = os.ReadFile(m.path("/etc/environment.d/90-zslm-nas-proxy.conf"))
	if e != nil || len(b) != 0 {
		t.Fatal("custom route became global")
	}
	cfg.Network, _ = cfg.Network.Redacted()
	if e = m.configure(cfg, true); e != nil {
		t.Fatal(e)
	}
	state, e := m.settings()
	if e != nil || state.Network.Routes[netcfg.APT].Password != "private-password" {
		t.Fatal("lost saved password")
	}
	cfg.Network.Hosts = map[string][]string{"pkg.test": {"192.0.2.1"}}
	if e = m.configure(cfg, true); e == nil {
		t.Fatal("credential moved after bootstrap changed")
	}
	cfg.Network.Hosts = nil
	r := cfg.Network.Routes[netcfg.APT]
	r.Proxy = "socks5://another.test:1080"
	cfg.Network.Routes[netcfg.APT] = r
	if e = m.configure(cfg, true); e == nil {
		t.Fatal("credential followed proxy")
	}
}
