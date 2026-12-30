package host

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Only the existing libvirt default NAT may be toggled. Never define a
// network, bridge a physical adapter or accept XML/virsh arguments via IPC.
type VMNetwork struct {
	UUID      string `json:"uuid"`
	Bridge    string `json:"bridge"`
	Subnet    string `json:"subnet"`
	Active    bool   `json:"active"`
	Autostart bool   `json:"autostart"`
	Ports     int    `json:"ports"`
	Token     string `json:"token"`
}

var (
	virtualBridge = regexp.MustCompile("^virbr[0-9]{1,9}$")
	errVMNetwork  = errors.New("无法核对 libvirt 的 default 网络。只支持持久化的 IPv4 私网 NAT，可选择无网卡模式")
	errVMPorts    = errors.New("仍有虚拟机连接此网络，请先关闭这些虚拟机")
)

func parseVMNetwork(info, definition string) (VMNetwork, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	yn := func(key string) bool { return fields[key] == "yes" || fields[key] == "no" }
	var def struct {
		XMLName xml.Name `xml:"network"`
		Name    string   `xml:"name"`
		ID      string   `xml:"uuid"`
		Bridge  struct {
			Name string `xml:"name,attr"`
		} `xml:"bridge"`
		Forward struct {
			Mode string `xml:"mode,attr"`
		} `xml:"forward"`
		IP []struct {
			Address string `xml:"address,attr"`
			Mask    string `xml:"netmask,attr"`
			Prefix  string `xml:"prefix,attr"`
		} `xml:"ip"`
	}
	if fields["Name"] != "default" || fields["Persistent"] != "yes" || !yn("Active") || !yn("Autostart") ||
		xml.Unmarshal([]byte(definition), &def) != nil || def.Name != "default" ||
		!uuid.MatchString(def.ID) || def.ID != fields["UUID"] || def.Forward.Mode != "nat" ||
		def.Bridge.Name != fields["Bridge"] || !virtualBridge.MatchString(def.Bridge.Name) || len(def.IP) != 1 {
		return VMNetwork{}, errVMNetwork
	}
	ip := def.IP[0]
	if ip.Mask != "" {
		mask, err := netip.ParseAddr(ip.Mask)
		if err != nil || !mask.Is4() || ip.Prefix != "" {
			return VMNetwork{}, errVMNetwork
		}
		bits, _ := net.IPMask(mask.AsSlice()).Size()
		ip.Prefix = fmt.Sprint(bits)
	}
	p, err := netip.ParsePrefix(ip.Address + "/" + ip.Prefix)
	if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 16 || p.Bits() > 30 {
		return VMNetwork{}, errVMNetwork
	}
	return VMNetwork{UUID: def.ID, Bridge: def.Bridge.Name, Subnet: p.Masked().String(), Active: fields["Active"] == "yes", Autostart: fields["Autostart"] == "yes"}, nil
}

func (m *Machine) readVMNetwork(ctx context.Context) (VMNetwork, error) {
	info, e := m.virsh(ctx, "net-info", "default")
	if e != nil {
		return VMNetwork{}, fmt.Errorf("%w: %v", errVMNetwork, e)
	}
	def, e := m.virsh(ctx, "net-dumpxml", "default", "--inactive")
	if e != nil {
		return VMNetwork{}, e
	}
	n, e := parseVMNetwork(info, def)
	if e != nil {
		return VMNetwork{}, e
	}
	ports := ""
	if n.Active {
		// The running definition may differ from the next boot's XML.
		live, err := m.virsh(ctx, "net-dumpxml", n.UUID)
		if err != nil {
			return VMNetwork{}, err
		}
		if active, err := parseVMNetwork(info, live); err != nil || active != n {
			return VMNetwork{}, errVMNetwork
		}
		ports, e = m.virsh(ctx, "net-port-list", n.UUID, "--uuid")
		if e != nil {
			return VMNetwork{}, e
		}
		for _, id := range strings.Fields(ports) {
			if !uuid.MatchString(id) {
				return VMNetwork{}, errVMNetwork
			}
			n.Ports++
		}
	}
	n.Token = secure.Digest(info + "\n" + def + "\n" + ports)
	return n, nil
}

func (n VMNetwork) change(r Request) (VMNetwork, []string, error) {
	if r.Name != "default" || r.Token == "" || r.Token != n.Token {
		return n, nil, errors.New("虚拟网络已变化，请重新打开网络设置")
	}
	var args []string
	switch {
	case r.Action == "start" && !n.Active:
		n.Active = true
		args = []string{"net-start", n.UUID}
	case r.Action == "stop" && n.Active:
		if n.Ports != 0 {
			return n, nil, errVMPorts
		}
		n.Active = false
		args = []string{"net-destroy", n.UUID}
	case r.Action == "enable" && !n.Autostart && n.Active:
		n.Autostart = true
		args = []string{"net-autostart", n.UUID}
	case r.Action == "disable" && n.Autostart:
		n.Autostart = false
		args = []string{"net-autostart", n.UUID, "--disable"}
	default:
		return n, nil, errors.New("虚拟网络操作不可用，请检查当前状态。首次设置开机启动前需先启动网络")
	}
	return n, args, nil
}

func checkVMSubnet(subnet string, addrs []net.Addr) error {
	target, err := netip.ParsePrefix(subnet)
	if err != nil {
		return errVMNetwork
	}
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return errVMNetwork
		}
		if p.Overlaps(target) {
			return fmt.Errorf("虚拟网段 %s 与主机接口地址 %s 冲突，已取消启动，请选择无网卡模式", subnet, p)
		}
	}
	return nil
}

func (m *Machine) vmNetwork(ctx context.Context, r Request) (Reply, error) {
	n, err := m.readVMNetwork(ctx)
	if err != nil {
		return Reply{}, err
	}
	if r.Action == "" {
		return Reply{VMNetwork: &n}, nil
	}
	want, args, err := n.change(r)
	if err != nil {
		return Reply{}, err
	}
	if r.Action == "start" {
		addrs, e := net.InterfaceAddrs()
		if e != nil {
			return Reply{}, e
		}
		if e = checkVMSubnet(n.Subnet, addrs); e != nil {
			return Reply{}, e
		}
	}
	if _, err = m.virsh(ctx, args...); err != nil {
		return Reply{}, fmt.Errorf("虚拟网络操作失败: %w", err)
	}
	after, err := m.readVMNetwork(ctx)
	if err != nil {
		return Reply{}, fmt.Errorf("操作已提交，但未能核实网络状态: %w", err)
	}
	if after.UUID != n.UUID || after.Active != want.Active || after.Autostart != want.Autostart ||
		after.Subnet != n.Subnet || after.Bridge != n.Bridge {
		return Reply{}, errors.New("网络状态与提交结果不一致，请重新检查")
	}
	return Reply{VMNetwork: &after}, nil
}
