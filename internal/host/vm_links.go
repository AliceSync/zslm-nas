package host

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/ports"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type VMAdapter struct {
	Slot   int    `json:"slot"`
	Source string `json:"source"`
	Model  string `json:"model"`
}
type Forward struct {
	Address  string `json:"address"`
	Protocol string `json:"protocol"`
	Listen   int    `json:"listen"`
	Guest    int    `json:"guest"`
}

var ifName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

func hostBridge(name string) bool {
	return ifName.MatchString(name) && !strings.HasPrefix(name, "virbr") && !strings.HasPrefix(name, "zv")
}
func vmHostLinks() ([]string, []string) {
	var bridges []string
	ips := []string{"127.0.0.1"}
	links, err := net.Interfaces()
	if err != nil {
		return bridges, ips
	}
	for _, link := range links {
		if link.Flags&net.FlagUp == 0 || link.Flags&net.FlagLoopback != 0 || !hostBridge(link.Name) {
			continue
		}
		if st, err := os.Stat("/sys/class/net/" + link.Name + "/bridge"); err == nil && st.IsDir() {
			bridges = append(bridges, link.Name)
		}
		addrs, _ := link.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
				ips = append(ips, p.Addr().String())
			}
		}
	}
	slices.Sort(bridges)
	slices.Sort(ips[1:])
	return bridges, ips
}
func (v VM) adapters() []VMAdapter {
	if !v.Network {
		return nil
	}
	return append([]VMAdapter{{Source: cmp.Or(v.Link, "default"), Slot: 1, Model: v.NIC}}, v.ExtraNICs...)
}
func (a VMAdapter) mac(id string) string {
	if a.Slot == 1 {
		return guestMAC(id)
	}
	// Use independent suffixes so removing another card never changes a MAC.
	return guestMAC(secure.Digest(fmt.Sprintf("nic-%d-%s", a.Slot, id)))
}
func (a VMAdapter) networkName() string {
	if name, ok := strings.CutPrefix(a.Source, "vnet:"); ok {
		return name
	}
	return "default"
}
func validLink(source string) bool {
	if source == "default" || source == "passt" {
		return true
	}
	if name, ok := strings.CutPrefix(source, "vnet:"); ok {
		return netAlias(name)
	}
	name, ok := strings.CutPrefix(source, "bridge:")
	return ok && hostBridge(name)
}
func (v VM) validLinks() error {
	if !v.Network && (len(v.ExtraNICs) != 0 || len(v.Forwards) != 0 || v.Link != "") {
		return errors.New("无网卡模式不能保留其他网卡或端口映射")
	}
	if len(v.ExtraNICs) > 3 || len(v.Forwards) > 16 {
		return errors.New("每台虚拟机最多 4 张网卡和 16 条映射")
	}
	seen := map[string]bool{}
	previous := 0
	for _, a := range v.adapters() {
		if a.Slot <= previous || a.Slot > 4 || !slices.Contains([]string{"virtio", "e1000e", "rtl8139"}, a.Model) || !validLink(a.Source) || seen[a.Source] {
			return errors.New("请检查网卡编号、驱动和来源，同一网络仅可接入一次")
		}
		previous = a.Slot
		seen[a.Source] = true
	}
	if len(v.Forwards) > 0 && !seen["passt"] {
		return errors.New("端口映射需要接入用户态 NAT 网卡")
	}
	for _, f := range v.Forwards {
		addr, e := netip.ParseAddr(f.Address)
		if e != nil || !addr.Is4() || !(addr.IsGlobalUnicast() || f.Address == "127.0.0.1") || f.Protocol != "tcp" && f.Protocol != "udp" || f.Listen < 1024 || f.Listen > 65535 || f.Guest < 1 || f.Guest > 65535 {
			return errors.New("端口映射须指定本机 IPv4 地址、TCP 或 UDP、高位监听端口和有效客户机端口")
		}
		if slices.Contains([]int{1900, 2022, 2049, 3493, 5353}, f.Listen) {
			return errors.New("监听端口由共享服务或 UPS 保留")
		}
		key := fmt.Sprint(f.Protocol, "/", f.Listen)
		if seen[key] {
			return errors.New("映射端口重复")
		}
		seen[key] = true
	}
	return nil
}

func (v VM) writeLinks(b *strings.Builder) {
	for _, a := range v.adapters() {
		kind, source := "network", fmt.Sprintf(`<source network="%s"/>`, netName(a.networkName()))
		if bridge, ok := strings.CutPrefix(a.Source, "bridge:"); ok {
			kind = "bridge"
			source = fmt.Sprintf(`<source bridge="%s"/>`, bridge)
		}
		if a.Source == "passt" {
			kind = "user"
			source = `<backend type="passt"/>`
		}
		fmt.Fprintf(b, `<interface type="%s"><mac address="%s"/>%s<model type="%s"/>`, kind, a.mac(v.UUID), source, a.Model)
		if a.Source == "passt" {
			for _, f := range v.Forwards {
				fmt.Fprintf(b, `<portForward proto="%s" address="%s"><range start="%d" to="%d"/></portForward>`, f.Protocol, f.Address, f.Listen, f.Guest)
			}
		}
		b.WriteString("</interface>")
	}
}

type nicXML struct {
	Type string `xml:"type,attr"`
	MAC  struct {
		Address string `xml:"address,attr"`
	} `xml:"mac"`
	Source struct {
		Network string `xml:"network,attr"`
		Bridge  string `xml:"bridge,attr"`
		Device  string `xml:"dev,attr"`
	} `xml:"source"`
	Model struct {
		Type string `xml:"type,attr"`
	} `xml:"model"`
	Backend struct {
		Type string `xml:"type,attr"`
		Log  string `xml:"logFile,attr"`
	} `xml:"backend"`
	Scripts      []struct{} `xml:"script"`
	DownScripts  []struct{} `xml:"downscript"`
	Addresses    []struct{} `xml:"ip"`
	Filters      []struct{} `xml:"filterref"`
	VirtualPorts []struct{} `xml:"virtualport"`
	Forward      []struct {
		Address  string `xml:"address,attr"`
		Device   string `xml:"dev,attr"`
		Protocol string `xml:"proto,attr"`
		Ranges   []struct {
			Start   int    `xml:"start,attr"`
			End     int    `xml:"end,attr"`
			To      int    `xml:"to,attr"`
			Exclude string `xml:"exclude,attr"`
		} `xml:"range"`
	} `xml:"portForward"`
}

func (v VM) verifyLinks(links []nicXML) bool {
	if !uuid.MatchString(v.UUID) || v.validLinks() != nil {
		return false
	}
	expected := map[string]VMAdapter{}
	for _, a := range v.adapters() {
		expected[a.mac(v.UUID)] = a
	}
	if len(links) != len(expected) {
		return false
	}
	for _, n := range links {
		a, ok := expected[n.MAC.Address]
		if !ok || n.Model.Type != a.Model || len(n.Scripts)+len(n.DownScripts)+len(n.Addresses)+len(n.Filters)+len(n.VirtualPorts) > 0 || n.Source.Device != "" || n.Backend.Log != "" {
			return false
		}
		delete(expected, n.MAC.Address)
		if a.Source == "passt" {
			if n.Type != "user" || n.Backend.Type != "passt" || n.Source.Network != "" || n.Source.Bridge != "" || len(n.Forward) != len(v.Forwards) {
				return false
			}
			remainder := slices.Clone(v.Forwards)
			for _, f := range n.Forward {
				if len(f.Ranges) != 1 || f.Device != "" {
					return false
				}
				r := f.Ranges[0]
				if r.End != 0 && r.End != r.Start || r.Exclude != "" && r.Exclude != "no" {
					return false
				}
				i := slices.Index(remainder, Forward{Address: f.Address, Protocol: f.Protocol, Listen: r.Start, Guest: cmp.Or(r.To, r.Start)})
				if i < 0 {
					return false
				}
				remainder = slices.Delete(remainder, i, i+1)
			}
			continue
		}
		if len(n.Forward) != 0 || n.Backend.Type != "" {
			return false
		}
		if bridge, ok := strings.CutPrefix(a.Source, "bridge:"); ok {
			if n.Type != "bridge" || n.Source.Bridge != bridge || n.Source.Network != "" {
				return false
			}
		} else if n.Type != "network" || n.Source.Network != netName(a.networkName()) || n.Source.Bridge != "" {
			return false
		}
	}
	return len(expected) == 0
}

func (m *Machine) eachVM(fn func(VM) error) error {
	files, e := filepath.Glob(m.vmRecord("*"))
	if e != nil {
		return e
	}
	for _, file := range files {
		var v VM
		if secure.LoadBounded(file, &v, 128<<10) != nil || validVM(v) != nil || !uuid.MatchString(v.UUID) || file != m.vmRecord(v.Name) {
			return errors.New("虚拟机记录异常，无法核对依赖")
		}
		if e = fn(v); e != nil {
			return e
		}
	}
	return nil
}
func checkPortBindings(v VM, ips []string, port int, others []VM) error {
	for _, f := range v.Forwards {
		if !slices.Contains(ips, f.Address) {
			return fmt.Errorf("映射地址 %s 已不在主机上", f.Address)
		}
		if f.Listen == port {
			return errors.New("管理端口禁止映射")
		}
		for _, vm := range others {
			if v.UUID == vm.UUID {
				continue
			}
			for _, p := range vm.Forwards {
				if f.Listen == p.Listen && f.Protocol == p.Protocol {
					return fmt.Errorf("端口 %d 已由虚拟机 %s 预留", f.Listen, vm.Name)
				}
			}
		}
	}
	return nil
}
func (m *Machine) checkForwards(v VM, ips []string) error {
	if len(v.Forwards) == 0 {
		return nil
	}
	var existing []VM
	if err := m.eachVM(func(other VM) error { existing = append(existing, other); return nil }); err != nil {
		return err
	}
	config := ports.Config{Port: 443}
	err := secure.LoadBounded("/var/lib/zslm-nas/entrance.json", &config, 64<<10)
	if err != nil && !os.IsNotExist(err) {
		return errors.New("无法确认管理端口，暂停配置映射")
	}
	live, le := liveBindings()
	if le != nil && !os.IsNotExist(le) {
		return errors.New("无法确认实际网页监听端口，暂停配置映射")
	}
	for _, f := range v.Forwards {
		if slices.Contains([]int{config.RedirectPort(), live.HTTP, live.HTTPS, live.TrialHTTP, live.TrialHTTPS}, f.Listen) {
			return errors.New("管理端口禁止映射")
		}
	}
	if err = checkPortBindings(v, ips, config.Port, existing); err != nil {
		return err
	}
	for _, f := range v.Forwards {
		addr := net.JoinHostPort(f.Address, strconv.Itoa(f.Listen))
		var conflict error
		if f.Protocol == "tcp" {
			var l net.Listener
			if l, conflict = net.Listen("tcp4", addr); conflict == nil {
				_ = l.Close()
			}
		} else {
			var c net.PacketConn
			if c, conflict = net.ListenPacket("udp4", addr); conflict == nil {
				_ = c.Close()
			}
		}
		if conflict != nil {
			if errors.Is(conflict, syscall.EADDRINUSE) {
				return fmt.Errorf("%s 已在使用", addr)
			}
			return fmt.Errorf("主机不能监听 %s：%w", addr, conflict)
		}
	}
	return nil
}

// Without a gateway passt may bind the host ports but silently omit
// DHCPv4, leaving the new guest unreachable. Check before defining it.
func gatewayAvailable(routes []defaultRoute) bool {
	for _, r := range routes {
		gw, e := netip.ParseAddr(r.Gateway)
		if e == nil && usableIPv4(gw) && ifName.MatchString(r.Dev) && !slices.Contains(r.Flags, "linkdown") && !slices.Contains(r.Flags, "dead") {
			return true
		}
	}
	return false
}
func (m *Machine) networkReady(ctx context.Context, v VM) error {
	if err := v.validLinks(); err != nil {
		return err
	}
	for _, a := range v.adapters() {
		if a.Source == "passt" {
			if !available("/usr/bin/passt") {
				return errors.New("请安装 Debian passt 后再使用用户态 NAT")
			}
			routes, routeErr := m.defaultRoutes(ctx)
			if routeErr != nil || !gatewayAvailable(routes) {
				return errors.New("用户态 NAT 需要主机具有可用的 IPv4 默认网关。请在系统设置的网络页面检查路由，或改用受管虚拟网络")
			}
			_, ips := vmHostLinks()
			if err := m.checkForwards(v, ips); err != nil {
				return err
			}
			continue
		}
		if bridge, ok := strings.CutPrefix(a.Source, "bridge:"); ok {
			bridges, _ := vmHostLinks()
			if !slices.Contains(bridges, bridge) {
				return errors.New("选择的主机网桥不存在或未启用")
			}
			continue
		}
		n, err := m.inspectNetwork(ctx, a.networkName())
		if err != nil {
			return err
		}
		if !n.Active {
			return fmt.Errorf("请先启动虚拟网络 %s，或修改网卡连接", n.Name)
		}
	}
	return nil
}
