package appliance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type Driver struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Match   bool   `json:"match"`
	Version string `json:"version,omitempty"`
}

var drivers = []struct{ pkg, title, match string }{
	{"linux-image-amd64", "Debian 标准内核与内核驱动", "kernel"},
	{"intel-microcode", "Intel 处理器微码", "GenuineIntel"},
	{"amd64-microcode", "AMD 处理器微码", "AuthenticAMD"},
	{"firmware-realtek", "Realtek 网络固件", "10ec:02"},
	{"firmware-iwlwifi", "Intel 无线网卡固件", "8086:0280"},
	{"firmware-atheros", "Atheros 网络固件", "168c:02"},
	{"firmware-mediatek", "MediaTek 网络固件", "14c3:02"},
	{"firmware-brcm80211", "Broadcom 无线固件", "14e4:0280"},
	{"firmware-amd-graphics", "AMD 图形固件", "1002:03"},
	{"firmware-intel-graphics", "Intel 图形固件", "8086:03"},
	{"firmware-qlogic", "QLogic 控制器固件", "1077:"},
}

func validDrivers(names []string) error {
	if len(names) > len(drivers) {
		return errors.New("固件选择超限")
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			return errors.New("重复的固件选项")
		}
		for _, d := range drivers {
			if n == d.pkg {
				seen[n] = true
				break
			}
		}
		if !seen[n] {
			return errors.New("仅允许指定的 Debian 内核与固件包")
		}
	}
	return nil
}
func (m *Engine) detect(ctx context.Context) []Driver {
	paths, _ := filepath.Glob(m.path("/sys/bus/pci/devices/*"))
	devices := []string{}
	for _, dir := range paths {
		v, _ := os.ReadFile(filepath.Join(dir, "vendor"))
		c, _ := os.ReadFile(filepath.Join(dir, "class"))
		devices = append(devices, strings.TrimPrefix(strings.TrimSpace(string(v)), "0x")+":"+strings.TrimPrefix(strings.TrimSpace(string(c)), "0x"))
	}
	cpu, _ := os.ReadFile(m.path("/proc/cpuinfo"))
	out := make([]Driver, 0, len(drivers))
	versions, _ := m.installedPackages(ctx)
	installed := map[string]string{}
	for name, version := range versions {
		key, _, _ := strings.Cut(name, ":")
		installed[key] = version
	}
	for _, d := range drivers {
		match := d.match == "kernel" || !strings.Contains(d.match, ":") && strings.Contains(string(cpu), d.match)
		for _, k := range devices {
			if strings.HasPrefix(k, d.match) {
				match = true
			}
		}
		out = append(out, Driver{ID: d.pkg, Title: d.title, Match: match, Version: installed[d.pkg]})
	}
	return out
}
