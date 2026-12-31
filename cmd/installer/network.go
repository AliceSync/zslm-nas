//go:build linux && amd64

package main

import (
	"crypto/pbkdf2"
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type nic struct {
	Name, MAC         string
	Wireless, Carrier bool
}

type network struct {
	Card                  nic
	Static                bool
	Address, Gateway, DNS string
	SSID, PSK             string
}

var validNIC = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

func cards() []nic {
	devices, _ := os.ReadDir("/sys/class/net")
	var list []nic
	for _, entry := range devices {
		name := entry.Name()
		path := "/sys/class/net/" + name
		if !validNIC.MatchString(name) || read(path+"/type") != "1" {
			continue
		}
		if _, err := os.Stat(path + "/device"); err != nil {
			continue
		}
		mac, err := net.ParseMAC(read(path + "/address"))
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			continue
		}
		_, w := os.Stat(path + "/wireless")
		_, p := os.Stat(path + "/phy80211")
		wireless := w == nil || p == nil
		if !wireless {
			_, _ = run(3*time.Second, "", "ip", "link", "set", "dev", name, "up")
		}
		list = append(list, nic{name, mac.String(), wireless, read(path+"/carrier") == "1"})
	}
	return list
}

func (n network) label() string {
	if n.Card.Name == "" {
		return "全部有线网卡 · DHCP"
	}
	label := n.Card.Name + "   " + n.Card.MAC
	if n.Card.Wireless {
		label += "   Wi-Fi"
	}
	if n.Static {
		return label + "   " + n.Address
	}
	return label + "   DHCP"
}

func (n network) validate() error {
	if n.Card.Name == "" {
		if n.Card != (nic{}) || n.Static {
			return errors.New("请先选择网卡")
		}
		return nil
	}
	mac, err := net.ParseMAC(n.Card.MAC)
	if err != nil || len(mac) != 6 || n.Card.MAC != mac.String() || !validNIC.MatchString(n.Card.Name) {
		return errors.New("网卡标识无效")
	}
	if n.Card.Wireless && (!validSSID(n.SSID) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(n.PSK)) {
		return errors.New("请先连接 Wi-Fi")
	}
	if !n.Static {
		return nil
	}
	ip, e := netip.ParsePrefix(n.Address)
	if e != nil || !ip.Addr().Is4() || !ip.Addr().IsGlobalUnicast() || ip.Bits() < 1 || ip.Bits() > 30 || !hostIP(ip, ip.Addr()) {
		return errors.New("地址需为可用的 IPv4 主机地址，前缀为 1 至 30")
	}
	gw, e := netip.ParseAddr(n.Gateway)
	if e != nil || !gw.IsGlobalUnicast() || gw == ip.Addr() || !hostIP(ip, gw) {
		return errors.New("网关需与本机同网段且地址不同")
	}
	dns, e := netip.ParseAddr(n.DNS)
	if e != nil || !dns.Is4() || !dns.IsGlobalUnicast() {
		return errors.New("请输入 IPv4 DNS 地址")
	}
	return nil
}

func hostIP(p netip.Prefix, a netip.Addr) bool {
	if !p.Contains(a) || p.Masked().Addr() == a {
		return false
	}
	// The next address must still belong to this subnet.
	return p.Contains(a.Next())
}

func validSSID(s string) bool {
	return len(s) > 0 && len(s) <= 32 && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func wifiKey(ssid, password string) (string, error) {
	if !validSSID(ssid) {
		return "", errors.New("网络名应为 1 至 32 字节")
	}
	if len(password) < 8 || len(password) > 63 || strings.IndexFunc(password, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
		return "", errors.New("WPA2 密码应为 8 至 63 个可打印英文字符")
	}
	// WPA2-Personal's specified PSK derivation. The passphrase never goes in
	// the process arguments, logs, installer image or the installed profile.
	key, e := pbkdf2.Key(sha1.New, password, []byte(ssid), 4096, 32)
	if e != nil {
		return "", errors.New("无法生成无线密钥")
	}
	return hex.EncodeToString(key), nil
}

func (n network) wifiConfig(ctrl string) string {
	return fmt.Sprintf("ctrl_interface=%s\nupdate_config=0\nnetwork={\n\tssid=%x\n\tscan_ssid=1\n\tkey_mgmt=WPA-PSK\n\tproto=RSN\n\tpairwise=CCMP\n\tpsk=%s\n}\n", ctrl, n.SSID, n.PSK)
}

//go:embed spare.network
var spareNetwork []byte

func (n network) write(root string) error {
	if e := n.validate(); e != nil {
		return e
	}
	if n.Card.Name == "" {
		return nil
	} // Preserve the image's wired fallback.
	conf := fmt.Sprintf("[Match]\nMACAddress=%s\n\n[Link]\nRequiredForOnline=routable\n\n[Network]\nIPv6AcceptRA=yes\nLinkLocalAddressing=ipv6\n", n.Card.MAC)
	if n.Static {
		conf += "Address=" + n.Address + "\nGateway=" + n.Gateway + "\nDNS=" + n.DNS + "\n"
	} else {
		conf += "DHCP=ipv4\n"
	}
	if e := os.WriteFile(root+"/etc/systemd/network/20-zslm-nas.network", []byte(conf), 0644); e != nil {
		return e
	}
	// Keep other wired ports offline until the administrator configures them.
	if e := os.WriteFile(root+"/etc/systemd/network/30-zslm-nas-spare.network", spareNetwork, 0644); e != nil {
		return e
	}
	if !n.Card.Wireless {
		return nil
	}
	// The cold boot may assign a different wlp* or wlan* name. Match the
	// selected MAC before 99-default.link and use the same name in the unit.
	link := "[Match]\nMACAddress=" + n.Card.MAC + "\n\n[Link]\nName=gnwifi0\n"
	if err := os.WriteFile(root+"/etc/systemd/network/10-zslm-nas-wifi.link", []byte(link), 0644); err != nil {
		return err
	}
	if err := os.MkdirAll(root+"/etc/wpa_supplicant", 0755); err != nil {
		return err
	}
	path := root + "/etc/wpa_supplicant/wpa_supplicant-gnwifi0.conf"
	if err := secret(path, n.wifiConfig("/run/wpa_supplicant")); err != nil {
		return err
	}
	unit := "/usr/lib/systemd/system/wpa_supplicant@.service"
	if _, err := os.Stat(root + unit); err != nil {
		return err
	}
	return os.Symlink(unit, root+"/etc/systemd/system/multi-user.target.wants/wpa_supplicant@gnwifi0.service")
}

func secret(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	e := f.Close()
	if err != nil {
		return err
	}
	return e
}

// iw hex-escapes non-printable bytes, including UTF-8. Do not interpret
// arbitrary backslash sequences as shell syntax or path components.
func scanNames(out string) []string {
	var names []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line, ok := strings.CutPrefix(strings.TrimLeft(line, "\t "), "SSID: ")
		if !ok {
			continue
		}
		var name strings.Builder
		for i := 0; i < len(line); i++ {
			if i+3 < len(line) && line[i:i+2] == `\x` {
				if ch, e := strconv.ParseUint(line[i+2:i+4], 16, 8); e == nil {
					name.WriteByte(byte(ch))
					i += 3
					continue
				}
			}
			name.WriteByte(line[i])
		}
		s := name.String()
		if !validSSID(s) || seen[s] {
			continue
		}
		names = append(names, s)
		seen[s] = true
	}
	return names
}

func wifiUp(card nic) error {
	if !validNIC.MatchString(card.Name) || !card.Wireless {
		return errors.New("请选择无线网卡")
	}
	_, e := run(5*time.Second, "", "ip", "link", "set", "dev", card.Name, "up")
	if e != nil {
		return errors.New("无线网卡未就绪，请检查开关和固件")
	}
	return nil
}

func scan(card nic) ([]string, error) {
	if err := wifiUp(card); err != nil {
		return nil, err
	}
	result, e := run(20*time.Second, "", "iw", "dev", card.Name, "scan")
	if e != nil {
		return nil, errors.New("扫描失败，请重试或手动输入网络名")
	}
	return scanNames(string(result)), nil
}

const controlDir = live + "/wifi"

func wifiStatus(card nic) bool {
	if !validNIC.MatchString(card.Name) {
		return false
	}
	reply, e := run(2*time.Second, "", "wpa_cli", "-p", controlDir, "-i", card.Name, "status")
	return e == nil && strings.Contains("\n"+string(reply)+"\n", "\nwpa_state=COMPLETED\n")
}

func disconnect(card nic) {
	if card.Wireless && validNIC.MatchString(card.Name) {
		_, _ = run(3*time.Second, "", "wpa_cli", "-p", controlDir, "-i", card.Name, "terminate")
	}
}

func connect(n network, password string) (string, error) {
	key, err := wifiKey(n.SSID, password)
	if err != nil {
		return "", err
	}
	n.PSK = key
	if err = wifiUp(n.Card); err != nil {
		return "", err
	}
	path := filepath.Join(live, "wifi.conf")
	if err = secret(path, n.wifiConfig(controlDir)); err != nil {
		return "", errors.New("无法写入临时无线配置")
	}
	defer os.Remove(path)
	if _, err = run(8*time.Second, "", "wpa_supplicant", "-B", "-i", n.Card.Name, "-c", path); err != nil {
		return "", errors.New("无法启动无线连接，请检查驱动")
	}
	for i := 0; i < 30; i++ {
		if wifiStatus(n.Card) {
			return key, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	disconnect(n.Card)
	return "", errors.New("无线连接失败，请检查网络名称、密码及 WPA2 支持")
}
