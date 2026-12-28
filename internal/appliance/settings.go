package appliance

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/AliceSync/go-nas/internal/secure"
)

// Sources is also checked against the installer template. The update worker
// points APT at only this file, even if other sources were added by hand.
const Sources = `Types: deb
URIs: https://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://security.debian.org/debian-security
Suites: trixie-security
Components: main non-free-firmware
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

func proxies(p string) []string {
	if p == "" {
		return nil
	}
	return []string{"http_proxy=" + p, "https_proxy=" + p, "HTTP_PROXY=" + p, "HTTPS_PROXY=" + p, "NO_PROXY=" + noProxy, "no_proxy=" + noProxy}
}

func (m *Engine) applyProxy(p string) error {
	var apt, env, shell string
	if p != "" {
		for _, proto := range []string{"http", "https"} {
			apt += "Acquire::" + proto + "::Proxy \"" + p + "/\";\n"
		}
		for _, x := range proxies(p) {
			env += x + "\n"
			a, b, _ := strings.Cut(x, "=")
			shell += "export " + a + "='" + b + "'\n"
		}
	}
	settings := []struct{ name, value string }{
		{"/etc/apt/apt.conf.d/90go-nas-proxy", apt},
		{"/etc/environment.d/90-go-nas-proxy.conf", env},
		{"/etc/profile.d/go-nas-proxy.sh", shell},
		{"/etc/systemd/system.conf.d/90-go-nas-proxy.conf", "[Manager]\n"},
	}
	if p != "" {
		settings[3].value += "DefaultEnvironment=" + strings.Join(proxies(p), " ") + "\n"
	}
	for _, s := range settings {
		if e := publicFile(m.path(s.name), []byte(s.value)); e != nil {
			return e
		}
	}
	// Also update the running system manager for services launched after the
	// change. Existing applications retain their process environment.
	args := []string{"unset-environment", "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "no_proxy"}
	if p != "" {
		args = append([]string{"set-environment"}, proxies(p)...)
	}
	_, err := m.quick(context.Background(), systemctl, args...)
	return err
}
func (m *Engine) changeSettings(next Settings) error {
	cfg, e := next.Normalized()
	if e != nil {
		return e
	}
	lock, e := m.exclusive()
	if e != nil {
		return e
	}
	defer lock.Close()
	old, e := m.settings()
	if e != nil {
		return e
	}
	if old.Proxy != cfg.Proxy {
		if e = m.applyProxy(cfg.Proxy); e != nil {
			if back := m.applyProxy(old.Proxy); back != nil {
				return errors.New("代理修改和回滚均失败，请在本机核对 APT 与 systemd 设置")
			}
			return e
		}
	}
	if e = secure.Save(m.file("system.json"), cfg); e != nil {
		if old.Proxy != cfg.Proxy {
			_ = m.applyProxy(old.Proxy)
		}
		return e
	}
	return nil
}
