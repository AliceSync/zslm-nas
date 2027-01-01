package appliance

import (
	"context"
	"errors"
	"log"
	"maps"
	"os"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Sources is also checked against the installer template. The update worker
// points APT at only this file, even if other sources were added by hand.
const Sources = `Types: deb
URIs: https://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main contrib non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://security.debian.org/debian-security
Suites: trixie-security
Components: main contrib non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
`

func (m *Engine) trusted() bool {
	f := m.path(source)
	st, e := os.Lstat(f)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return false
	}
	b, e := os.ReadFile(f)
	return e == nil && string(b) == Sources
}

func (m *Engine) exclusive() (*os.File, error) {
	f, e := os.OpenFile(m.file("maintenance.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("系统更新正在执行，请稍后再试")
	}
	return f, nil
}

const noProxy = "127.0.0.1,localhost,::1,.local"

func proxies(p string, exceptions []string) []string {
	if p == "" {
		return nil
	}
	exclude := strings.Join(append([]string{noProxy}, exceptions...), ",")
	return []string{"http_proxy=" + p, "https_proxy=" + p, "HTTP_PROXY=" + p, "HTTPS_PROXY=" + p, "NO_PROXY=" + exclude, "no_proxy=" + exclude}
}

func (m *Engine) applyProxy(profile netcfg.Profile) error {
	var apt, env, shell string
	p := profile.EnvironmentProxy()
	if addr := profile.APTTransport(""); addr != "" {
		for _, proto := range []string{"http", "https"} {
			key := "Acquire::" + proto + "::Proxy"
			apt += key + " \"" + addr + "\";\n"
			for _, host := range []string{"deb.debian.org", "security.debian.org"} {
				if specific := profile.APTTransport(host); specific != addr {
					apt += key + "::" + host + " \"" + specific + "\";\n"
				}
			}
		}
	}
	if p != "" {
		for _, x := range proxies(p, profile.Bypass) {
			env += x + "\n"
			a, b, _ := strings.Cut(x, "=")
			shell += "export " + a + "='" + b + "'\n"
		}
	}
	settings := []struct{ name, value string }{
		{"/etc/apt/apt.conf.d/90zslm-nas-proxy", apt},
		{"/etc/environment.d/90-zslm-nas-proxy.conf", env},
		{"/etc/profile.d/zslm-nas-proxy.sh", shell},
		{"/etc/systemd/system.conf.d/90-zslm-nas-proxy.conf", "[Manager]\n"},
	}
	if p != "" {
		settings[3].value += "DefaultEnvironment=" + strings.Join(proxies(p, profile.Bypass), " ") + "\n"
	}
	for _, v := range settings {
		if err := publicFile(m.path(v.name), []byte(v.value)); err != nil {
			return err
		}
	}
	args := []string{"unset-environment", "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "no_proxy"}
	if p != "" {
		args = append([]string{"set-environment"}, proxies(p, profile.Bypass)...)
	}
	_, e := m.quick(context.Background(), systemctl, args...)
	return e
}
func (m *Engine) changeSettings(v Settings) error { return m.configure(v, false) }

type networkTrial struct {
	ID    string
	Until int64
	Old   Settings
}

const trialFile = "network-trial.json"

func (m *Engine) pending() (*networkTrial, error) {
	var n networkTrial
	if e := secure.Load(m.file(trialFile), &n); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	if !secure.Hex(n.ID, 16) {
		return nil, os.ErrInvalid
	}
	return &n, nil
}

// LinkTrial is staged by networkd's controller. The independent maintenance
// process checks the same file under the cross-process maintenance lock.
const LinkTrial = "/run/systemd/network/01-zslm-nas-trial.network"

func (m *Engine) StageInterface(ctx context.Context, stage func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	lock, err := m.exclusive()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = m.noTrial(); err != nil {
		return err
	}
	r, err := m.readReport(ctx, true)
	if err != nil || r.Status == "running" || r.Status == "queued" || m.stopping() {
		return errors.New("请等待维护或电源任务完成后再试用网卡设置")
	}
	return stage()
}
func (m *Engine) noTrial() error {
	if _, err := os.Lstat(m.path(LinkTrial)); !os.IsNotExist(err) {
		return errors.New("请先确认或还原网卡设置")
	}
	if t, e := m.pending(); e != nil || t != nil {
		return errors.New("请先确认或还原本次网络设置")
	}
	return nil
}
func (m *Engine) configure(next Settings, trial bool) error {
	lock, e := m.exclusive()
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = m.noTrial(); e != nil {
		return e
	}
	old, e := m.settings()
	if e != nil {
		return e
	}
	keepSecret := false
	var retained []string
	if trial {
		next.Mode = old.Mode
		next.Schedule = old.Schedule
		next.Drivers = old.Drivers
		// Never carry a saved password across a change in proxy authority or account.
		if old.Network.User != "" && next.Network.User == old.Network.User && next.Proxy == old.Proxy && next.Network.Password == "" {
			keepSecret = true
			next.Network.Password = old.Network.Password
		}
		if next.Network.Routes != nil {
			next.Network.Routes = maps.Clone(next.Network.Routes)
			for id, r := range next.Network.Routes {
				prev := old.Network.Routes[id]
				if r.Mode == "custom" && prev.Mode == "custom" && r.User != "" && r.User == prev.User && r.Proxy == prev.Proxy && r.Password == "" {
					r.Password = prev.Password
					next.Network.Routes[id] = r
					if !strings.HasPrefix(r.Proxy, "https://") {
						retained = append(retained, id)
					}
				}
			}
		}
	}
	cfg, e := next.Normalized()
	if e != nil {
		return e
	}
	if len(retained) > 0 || keepSecret && !strings.HasPrefix(cfg.Proxy, "https://") {
		// HTTP CONNECT and SOCKS5 cannot authenticate the proxy hostname.
		// A changed DNS provider or bootstrap mapping can change the recipient.
		a, b := old.Network, cfg.Network
		if a.DNS != b.DNS || a.DoHProxy != b.DoHProxy || a.Routes[netcfg.DoH] != b.Routes[netcfg.DoH] || a.DNS == "doh" && a.DoHProxy && a.Routes[netcfg.DoH].Mode == "" && old.Proxy != cfg.Proxy || !reflect.DeepEqual(a.Resolvers, b.Resolvers) || !reflect.DeepEqual(a.Hosts, b.Hosts) {
			return errors.New("解析路径已变更，请核对代理并重新输入代理密码")
		}
	}
	change := !reflect.DeepEqual(old.NetworkProfile(), cfg.NetworkProfile())
	if !change {
		return m.saveSettings(old, cfg)
	}
	n := networkTrial{ID: secure.Random(16), Until: time.Now().Unix() + 120, Old: old}
	if e = secure.Save(m.file(trialFile), n); e != nil {
		return e
	}
	if e = m.installNetwork(cfg); e != nil {
		if err := m.installNetwork(old); err != nil {
			return errors.New("网络回滚未完成，请在本机控制台检查 zslm-nas-agent 和 zslm-nas-net")
		}
		if err := m.removeTrial(); err != nil {
			return err
		}
		return e
	}
	if !trial {
		return m.removeTrial()
	}
	return nil
}

func (m *Engine) removeTrial() error {
	if err := os.Remove(m.file(trialFile)); err != nil {
		return err
	}
	f, err := os.Open(m.Dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func (m *Engine) finishTrial(id string, keep bool) error {
	lock, e := m.exclusive()
	if e != nil {
		return e
	}
	defer lock.Close()
	n, e := m.pending()
	if e != nil {
		return e
	}
	if n == nil || !secure.Same(n.ID, id) {
		return errors.New("网络设置已处理，请刷新")
	}
	expired := time.Now().Unix() >= n.Until
	if !keep || expired {
		v, err := n.Old.Normalized()
		if err != nil {
			return err
		}
		if err = m.installNetwork(v); err != nil {
			return err
		}
	}
	if e = m.removeTrial(); e != nil {
		return e
	}
	if expired && keep {
		return errors.New("确认超时，已还原旧设置")
	}
	return nil
}

func (m *Engine) installNetwork(cfg Settings) error {
	p := cfg.NetworkProfile()
	if e := secure.Save(m.file("netprofile.json"), p); e != nil {
		return e
	}
	if p.Active() {
		if _, e := m.quick(context.Background(), systemctl, "restart", "zslm-nas-net.service"); e != nil {
			return errors.New("网络服务未就绪，请检查本机 DNS 与代理端口是否被占用")
		}
	}
	if e := m.writeDNS(p); e != nil {
		return e
	}
	if e := m.applyProxy(p); e != nil {
		return e
	}
	if !p.Active() {
		if _, e := m.quick(context.Background(), systemctl, "stop", "zslm-nas-net.service"); e != nil {
			return e
		}
	}
	if e := secure.Save(m.file("system.json"), cfg); e != nil {
		return e
	}
	// The connector re-reads the current profile from the authenticated socket.
	// Do not restart it synchronously while its local API is waiting on this lock.
	_, e := m.quick(context.Background(), systemctl, "try-restart", "--no-block", "zslm-nas-link.service")
	return e
}
func (m *Engine) rollback(aborted bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, err := m.pending()
	if err != nil || n == nil {
		return err
	}
	if !aborted && time.Now().Unix() < n.Until {
		return nil
	}
	return m.finishTrial(n.ID, false)
}
func (m *Engine) WatchNetwork(ctx context.Context) {
	if !Enabled() {
		return
	}
	if err := m.rollback(true); err != nil {
		log.Print("network recovery pending: ", err)
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.rollback(false); err != nil {
				log.Print("network rollback: ", err)
			}
		}
	}
}

// ResetNetwork is a local console recovery operation. It does not change
// NAS credentials, storage policy, update mode or driver configuration.
func (m *Engine) ResetNetwork() error {
	if os.Geteuid() != 0 || !Enabled() {
		return os.ErrPermission
	}
	if e := m.rollback(true); e != nil {
		return e
	}
	current, e := m.settings()
	if e != nil {
		return e
	}
	current.Proxy = ""
	current.Network = netcfg.Profile{}
	return m.changeSettings(current)
}
