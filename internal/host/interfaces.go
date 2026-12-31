package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	networkctl    = "/usr/bin/networkctl"
	runtimeLinks  = "/run/systemd/network"
	savedLinks    = "/etc/systemd/network"
	linkTrial     = appliance.LinkTrial
	primaryLink   = savedLinks + "/20-zslm-nas.network"
	spareLink     = savedLinks + "/30-zslm-nas-spare.network"
	netHeader     = "# managed by zslm-nas/networkd v1\n"
	trialLifetime = 120 * time.Second
)

type LinkConfig struct {
	Mode    string   `json:"mode"`
	Address string   `json:"address,omitempty"`
	Gateway string   `json:"gateway,omitempty"`
	DNS     []string `json:"dns,omitempty"`
	Metric  int      `json:"metric,omitempty"`
	MTU     int      `json:"mtu,omitempty"`
	IPv6    bool     `json:"ipv6"`
}
type InterfaceStatus struct {
	Name      string     `json:"name"`
	MAC       string     `json:"mac"`
	MTU       int        `json:"mtu"`
	Up        bool       `json:"up"`
	Speed     int        `json:"speed,omitempty"`
	Spare     bool       `json:"spare,omitempty"`
	Wireless  bool       `json:"wireless"`
	Addresses []string   `json:"addresses"`
	Gateway   string     `json:"gateway,omitempty"`
	Driver    string     `json:"driver,omitempty"`
	Blocked   string     `json:"blocked,omitempty"`
	Config    LinkConfig `json:"config"`
	Token     string     `json:"token,omitempty"`
}
type LinkTrial struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	MAC    string     `json:"mac"`
	Config LinkConfig `json:"config"`
	Until  time.Time  `json:"until"`
	Ready  bool       `json:"ready"`
	Origin string     `json:"-"`
}
type Interfaces struct {
	Items   []InterfaceStatus `json:"items"`
	Trial   *LinkTrial        `json:"trial,omitempty"`
	Warning string            `json:"warning,omitempty"`
}
type linkState struct {
	mu      sync.Mutex
	pending *LinkTrial
	warning string
}

func usableIPv4(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 224
}
func usableHost(sub netip.Prefix, ip netip.Addr) bool {
	if !usableIPv4(ip) || !sub.Contains(ip) {
		return false
	}
	if sub.Bits() >= 31 {
		return true
	}
	if ip == sub.Masked().Addr() {
		return false
	}
	return sub.Contains(ip.Next())
}

func (c LinkConfig) validate() error {
	if c.Metric < 0 || c.Metric > 65535 || c.MTU != 0 && (c.MTU < 1280 || c.MTU > 9216) {
		return errors.New("路由优先级须为 0–65535，MTU 为自动或 1280–9216")
	}
	if len(c.DNS) > 4 {
		return errors.New("最多四个 DNS 地址")
	}
	for _, s := range c.DNS {
		a, e := netip.ParseAddr(s)
		if e != nil || a.Is4In6() || !a.IsGlobalUnicast() || !a.Is4() && !c.IPv6 {
			return errors.New("请检查 DNS 地址与 IPv6 设置")
		}
	}
	switch c.Mode {
	case "dhcp":
		if c.Address != "" || c.Gateway != "" {
			return errors.New("自动获取地址时请留空手动地址与网关")
		}
	case "static":
		p, e := netip.ParsePrefix(c.Address)
		if e != nil || p.Bits() < 1 || p.Bits() > 31 || !usableHost(p, p.Addr()) {
			return errors.New("请填写带前缀的有效主机 IPv4 地址，例如 192.168.1.20/24")
		}
		if c.Gateway != "" {
			gw, err := netip.ParseAddr(c.Gateway)
			if err != nil || gw == p.Addr() || !usableHost(p, gw) {
				return errors.New("网关须为本机同网段的另一个可用地址")
			}
		}
	default:
		return errors.New("请使用 DHCP 或静态 IPv4")
	}
	return nil
}
func validLinkMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && len(hw) == 6 && hw.String() == mac && hw[0]&1 == 0 && mac != "00:00:00:00:00:00"
}
func savedLink(mac string) string {
	return filepath.Join(savedLinks, "05-zslm-nas-"+strings.ReplaceAll(mac, ":", "")+".network")
}
func (c LinkConfig) document(mac string) ([]byte, error) {
	if !validLinkMAC(mac) {
		return nil, errors.New("网卡标识无效")
	}
	if e := c.validate(); e != nil {
		return nil, e
	}
	var b strings.Builder
	required := "routable"
	if c.Mode == "static" && c.Gateway == "" {
		required = "no"
	}
	fmt.Fprintf(&b, "%s[Match]\nMACAddress=%s\n\n[Link]\nRequiredForOnline=%s\n", netHeader, mac, required)
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTUBytes=%d\n", c.MTU)
	}
	b.WriteString("\n[Network]\n")
	if c.IPv6 {
		b.WriteString("IPv6AcceptRA=yes\nLinkLocalAddressing=ipv6\n")
	} else {
		b.WriteString("IPv6AcceptRA=no\nLinkLocalAddressing=no\n")
	}
	if c.Mode == "dhcp" {
		b.WriteString("DHCP=ipv4\n")
	} else {
		fmt.Fprintf(&b, "Address=%s\n", c.Address)
	}
	for _, dns := range c.DNS {
		fmt.Fprintf(&b, "DNS=%s\n", dns)
	}
	if c.Mode == "dhcp" {
		b.WriteString("\n[DHCPv4]\n")
		if len(c.DNS) > 0 {
			b.WriteString("UseDNS=no\n")
		}
		if c.Metric > 0 {
			fmt.Fprintf(&b, "RouteMetric=%d\n", c.Metric)
		}
	} else if c.Gateway != "" {
		fmt.Fprintf(&b, "\n[Route]\nGateway=%s\n", c.Gateway)
		if c.Metric > 0 {
			fmt.Fprintf(&b, "Metric=%d\n", c.Metric)
		}
	}
	return []byte(b.String()), nil
}

func parseLinkConfig(raw string) LinkConfig {
	c := LinkConfig{Mode: "dhcp", IPv6: true}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "Address":
			c.Mode = "static"
			c.Address = v
		case "Gateway":
			c.Gateway = v
		case "DNS":
			c.DNS = append(c.DNS, strings.Fields(v)...)
		case "Metric", "RouteMetric":
			c.Metric, _ = strconv.Atoi(v)
		case "MTUBytes":
			c.MTU, _ = strconv.Atoi(v)
		case "IPv6AcceptRA":
			c.IPv6 = v == "yes"
		}
	}
	return c
}

// Never replace an externally managed file, symlink, hard link or FIFO.
func managedLinkFile(name string) ([]byte, error) {
	st, e := os.Lstat(name)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Size() > 16384 || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, errors.New("网卡配置所有者或权限异常")
	}
	raw, e := os.ReadFile(name)
	if e != nil || !bytes.HasPrefix(raw, []byte(netHeader)) {
		return nil, errors.New("同名网络配置未由本系统管理")
	}
	return raw, nil
}
func publishSystemConfig(name string, data []byte, mode os.FileMode, gid int) error {
	dir := filepath.Dir(name)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("系统配置目录不安全")
	}
	f, err := os.CreateTemp(dir, ".nas-pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chown(0, gid)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), name); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func inspectLink(link net.Interface, trial *LinkTrial) InterfaceStatus {
	name, mac := link.Name, link.HardwareAddr.String()
	s := InterfaceStatus{Name: name, MAC: mac, MTU: link.MTU, Up: link.Flags&net.FlagUp != 0 && link.Flags&net.FlagRunning != 0}
	if !ifName.MatchString(name) {
		s.Blocked = "非标准接口名"
		return s
	}
	root := filepath.Join("/sys/class/net", name)
	_, wifi := os.Stat(root + "/wireless")
	s.Wireless = wifi == nil
	if driver, e := os.Readlink(root + "/device/driver"); e == nil {
		s.Driver = filepath.Base(driver)
	}
	if speed, e := strconv.Atoi(field(root + "/speed")); e == nil && speed > 0 {
		s.Speed = speed
	}
	addrs, _ := link.Addrs()
	for _, a := range addrs {
		s.Addresses = append(s.Addresses, a.String())
	}
	slices.Sort(s.Addresses)
	if !validLinkMAC(mac) || s.Driver == "" {
		s.Blocked = "虚拟接口或没有可用设备标识"
		return s
	}
	if _, err := os.Lstat(root + "/master"); !os.IsNotExist(err) {
		s.Blocked = "属于网桥或聚合组，请在对应控制器管理"
		return s
	}
	file := savedLink(mac)
	current, err := managedLinkFile(file)
	if err != nil {
		s.Blocked = err.Error()
		return s
	}
	status := field("/run/systemd/netif/links/" + strconv.Itoa(link.Index))
	path := ""
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "NETWORK_FILE=") {
			path = strings.TrimPrefix(line, "NETWORK_FILE=")
		}
	}
	s.Spare = path == spareLink && !s.Wireless
	allowed := path == primaryLink || s.Spare || path == file || path == linkTrial && trial != nil && trial.MAC == mac
	if !allowed || !available(networkctl) {
		s.Blocked = "当前不由作死Nas 的 systemd-networkd 配置管理"
		return s
	}
	if path == linkTrial {
		current, err = managedLinkFile(linkTrial)
	} else if path == primaryLink || s.Spare {
		if current != nil {
			s.Blocked = "系统未应用当前网卡配置，请检查 networkd"
			return s
		}
		current, err = os.ReadFile(path)
	}
	if err != nil || len(current) == 0 {
		s.Blocked = "当前网卡配置不可读"
		return s
	}
	s.Config = parseLinkConfig(string(current))
	if s.Spare {
		s.Config = LinkConfig{Mode: "dhcp", Metric: 2048}
	}
	s.Token = revisionOf([]string{name, mac, strconv.Itoa(link.Index), string(current)})
	return s
}

type defaultRoute struct {
	Dev     string
	Gateway string
	Metric  int
	Flags   []string
}

func (m *Machine) defaultRoutes(ctx context.Context) ([]defaultRoute, error) {
	raw, err := m.r.run(ctx, 4*time.Second, nil, "/usr/sbin/ip", "-j", "-4", "route", "show", "default")
	if err != nil {
		return nil, err
	}
	var routes []defaultRoute
	if err = json.Unmarshal(raw, &routes); err != nil {
		return nil, err
	}
	return routes, nil
}
func (m *Machine) readLinks(ctx context.Context) (Interfaces, error) {
	all, err := net.Interfaces()
	if err != nil {
		return Interfaces{}, err
	}
	s := Interfaces{Warning: m.links.warning}
	if t := m.links.pending; t != nil {
		copy := *t
		s.Trial = &copy
	}
	routes, routeErr := m.defaultRoutes(ctx)
	if routeErr != nil && s.Warning == "" {
		s.Warning = "无法读取当前默认路由，请核对 iproute2 服务环境"
	}
	for _, link := range all {
		if link.Flags&net.FlagLoopback != 0 {
			continue
		}
		item := inspectLink(link, s.Trial)
		best := 1 << 30
		for _, r := range routes {
			if r.Dev == link.Name && r.Metric < best {
				item.Gateway = r.Gateway
				best = r.Metric
			}
		}
		s.Items = append(s.Items, item)
	}
	rejectAmbiguousLinks(s.Items)
	return s, nil
}

func rejectAmbiguousLinks(items []InterfaceStatus) {
	counts := map[string]int{}
	for _, item := range items {
		if item.Driver != "" && validLinkMAC(item.MAC) {
			counts[item.MAC]++
		}
	}
	for i := range items {
		item := &items[i]
		if item.Blocked == "" && counts[item.MAC] > 1 {
			item.Blocked = "多张网卡使用同一 MAC 地址，请先修正设备标识"
			item.Token = ""
		}
	}
}

func anyAddress(item InterfaceStatus, address string) bool {
	for _, entry := range item.Addresses {
		p, e := netip.ParsePrefix(entry)
		if e == nil && (address == p.Addr().String() || address == "" && usableIPv4(p.Addr())) {
			return true
		}
	}
	return false
}
func (m *Machine) reloadLink(name string) error {
	_, err := m.r.run(context.Background(), 12*time.Second, nil, networkctl, "reload")
	if err != nil || name == "" {
		return err
	}
	_, err = m.r.run(context.Background(), 15*time.Second, nil, networkctl, "reconfigure", name)
	return err
}

// The persistent file stays unchanged during a trial. Reboot discards
// /run, and agent restart removes only our own trial file before serving.
func (m *Machine) discardLink(name string) error {
	b, err := managedLinkFile(linkTrial)
	if err != nil {
		return err
	}
	if b != nil {
		if err = os.Remove(linkTrial); err != nil {
			return err
		}
		return m.reloadLink(name)
	}
	return nil
}
func (m *Machine) restoreLinks() {
	m.links.mu.Lock()
	defer m.links.mu.Unlock()
	if err := m.discardLink(""); err != nil {
		m.links.warning = "检查临时网卡配置失败：" + err.Error()
		log.Print(m.links.warning)
	}
}
func (m *Machine) cancelLink(reason string) error {
	st := &m.links
	if st.pending == nil {
		return nil
	}
	t := st.pending
	st.pending = nil
	err := m.discardLink(t.Name)
	st.warning = reason
	if err != nil {
		st.warning += "，恢复配置时发生错误：" + err.Error()
		// A reload could fail while networkd restarts. Retry even if the
		// staged file was already removed. Never disturb a later trial.
		time.AfterFunc(8*time.Second, func() {
			st.mu.Lock()
			defer st.mu.Unlock()
			if st.pending == nil {
				if e := m.discardLink(t.Name); e == nil {
					_ = m.reloadLink(t.Name)
				}
			}
		})
	}
	log.Printf("网卡 %s：%s", t.Name, st.warning)
	return err
}
func (m *Machine) startLink(t *LinkTrial) error {
	if _, err := managedLinkFile(linkTrial); err != nil {
		return err
	}
	if err := os.MkdirAll(runtimeLinks, 0755); err != nil {
		return err
	}
	raw, e := t.Config.document(t.MAC)
	if e != nil {
		return e
	}
	if e = publishSystemConfig(linkTrial, raw, 0644, 0); e != nil {
		_ = m.discardLink("")
		return e
	}
	st := &m.links
	st.pending = t
	st.warning = ""
	time.AfterFunc(trialLifetime, func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.pending == t {
			_ = m.cancelLink("网卡试用超时，已请求还原")
		}
	})
	// Send the receipt before networkd may withdraw the caller's address.
	time.AfterFunc(time.Second, func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.pending != t {
			return
		}
		if err := m.reloadLink(t.Name); err != nil {
			_ = m.cancelLink("试用未能应用：" + err.Error())
			return
		}
		t.Ready = true
	})
	return nil
}
func verifyTrial(t *LinkTrial, item InterfaceStatus, local string) error {
	if !t.Ready || time.Now().After(t.Until) || item.MAC != t.MAC || item.Name != t.Name || item.Blocked != "" || !item.Up {
		return errors.New("网卡身份或配置未就绪，无法确认")
	}
	if t.Config.Mode == "static" && !slices.Contains(item.Addresses, t.Config.Address) || !anyAddress(item, "") {
		return errors.New("新配置尚未获取预期 IPv4 地址")
	}
	if t.Origin != "" && (!anyAddress(item, local) || t.Config.Mode == "static" && strings.Split(t.Config.Address, "/")[0] != local) {
		return errors.New("请先从新的网卡管理地址登录并确认")
	}
	return nil
}
func (m *Machine) interfaces(ctx context.Context, r Request) (Reply, error) {
	st := &m.links
	st.mu.Lock()
	defer st.mu.Unlock()
	view, e := m.readLinks(ctx)
	if e != nil {
		return Reply{}, e
	}
	if r.Action == "" {
		return Reply{Interfaces: &view}, nil
	}
	idx := slices.IndexFunc(view.Items, func(item InterfaceStatus) bool { return item.Name == r.Name })
	if r.Action == "restore" && st.pending != nil && st.pending.ID == r.Token && st.pending.Name == r.Name {
		if e = m.cancelLink("已请求还原网卡设置"); e != nil {
			return Reply{}, e
		}
	} else {
		if idx < 0 || view.Items[idx].Blocked != "" {
			return Reply{}, errors.New("网卡不存在或不受管理")
		}
		item := view.Items[idx]
		switch r.Action {
		case "try":
			if st.pending != nil {
				return Reply{}, errors.New("请先确认或还原正在试用的网卡")
			}
			if r.Link == nil || item.Token != r.Token || r.Token == "" {
				return Reply{}, errors.New("网卡已变化，请刷新")
			}
			if e = r.Link.validate(); e != nil {
				return Reply{}, e
			}
			if r.Link.Mode == "static" {
				p, _ := netip.ParsePrefix(r.Link.Address)
				for _, other := range view.Items {
					if other.Name == item.Name {
						continue
					}
					for _, address := range other.Addresses {
						sub, err := netip.ParsePrefix(address)
						if err == nil && sub.Overlaps(p) {
							return Reply{}, fmt.Errorf("网段与 %s 重叠", other.Name)
						}
					}
				}
			}
			t := &LinkTrial{Name: item.Name, MAC: item.MAC, Config: *r.Link, ID: secure.Random(16), Until: time.Now().Add(trialLifetime)}
			if anyAddress(item, r.Local) {
				t.Origin = r.Local
			}
			if m.appliance == nil {
				return Reply{}, os.ErrPermission
			}
			if e = m.appliance.StageInterface(ctx, func() error { return m.startLink(t) }); e != nil {
				return Reply{}, e
			}
		case "keep":
			t := st.pending
			if t == nil || t.ID != r.Token || t.Name != item.Name {
				return Reply{}, errPlan
			}
			if err := verifyTrial(t, item, r.Local); err != nil {

				return Reply{}, err
			}
			status := field("/run/systemd/netif/links/" + strconv.Itoa(mustLinkIndex(item.Name)))
			if !slices.Contains(strings.Split(status, "\n"), "NETWORK_FILE="+linkTrial) {
				return Reply{}, errors.New("临时配置未由 networkd 接管，无法保留")
			}
			raw, e := t.Config.document(t.MAC)
			staged, se := managedLinkFile(linkTrial)
			if e != nil || se != nil || !bytes.Equal(raw, staged) {
				return Reply{}, errors.New("试用期间网卡配置已被外部修改")
			}
			name := savedLink(t.MAC)
			if _, e = managedLinkFile(name); e != nil {
				return Reply{}, e
			}
			if e = publishSystemConfig(name, raw, 0644, 0); e != nil {
				return Reply{}, e
			}
			st.pending = nil
			st.warning = ""
			if e = m.discardLink(""); e != nil {
				st.warning = "已保留网卡配置，重新读取失败：" + e.Error()
			}
		default:
			return Reply{}, os.ErrInvalid
		}
	}
	view, e = m.readLinks(ctx)
	return Reply{Interfaces: &view}, e
}
func mustLinkIndex(name string) int {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return -1
	}
	return link.Index
}
