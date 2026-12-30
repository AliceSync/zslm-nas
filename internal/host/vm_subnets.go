package host

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type NetworkSpec struct {
	Mode    string `json:"mode"`
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway"`
	Start   string `json:"start,omitempty"`
	End     string `json:"end,omitempty"`
}

type VMNetworkList struct {
	Items     []VMNetwork `json:"items"`
	Bridges   []string    `json:"bridges"`
	Addresses []string    `json:"addresses"`
	Passt     bool        `json:"passt"`
	Warnings  []string    `json:"warnings,omitempty"`
}

const maxSubnets = 16

func netAlias(s string) bool { return s != "default" && s != "passt" && model.Name(s) }
func netName(name string) string {
	if name == "default" {
		return name
	}
	return "zslmnas-" + name
}
func netBridge(id string) string                    { return "zv" + strings.ReplaceAll(id, "-", "")[:12] }
func (m *Machine) networkRecord(name string) string { return filepath.Join(m.db, "vnet-"+name+".json") }
func (n VMNetwork) spec() NetworkSpec {
	return NetworkSpec{n.Mode, n.Subnet, n.Gateway, n.Start, n.End}
}
func (n VMNetwork) identity() VMNetwork {
	n.Ports = 0
	n.Active = false
	n.Autostart = false
	n.Token = ""
	return n
}
func (s NetworkSpec) validate() error {
	if !slices.Contains([]string{"nat", "isolated", "route"}, s.Mode) {
		return errors.New("网络模式须为 NAT、隔离或路由")
	}
	prefix, e := netip.ParsePrefix(s.Subnet)
	if e != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 16 || prefix.Bits() > 30 || prefix.Masked().String() != s.Subnet {
		return errors.New("请输入 IPv4 私有网段的网络地址，前缀范围为 /16 至 /30")
	}
	end := prefix.Addr().As4()
	bits := uint32(math.MaxUint32) >> prefix.Bits()
	end[2] |= byte(bits >> 8)
	end[3] |= byte(bits)
	valid := func(addr string) netip.Addr {
		a, err := netip.ParseAddr(addr)
		if err != nil || !prefix.Contains(a) || a == prefix.Addr() || a == netip.AddrFrom4(end) {
			return netip.Addr{}
		}
		return a
	}
	gw := valid(s.Gateway)
	if !gw.IsValid() {
		return errors.New("网关应在网段内，不能为网络地址或广播地址")
	}
	if s.Start == "" && s.End == "" {
		return nil
	}
	a, b := valid(s.Start), valid(s.End)
	if !a.IsValid() || !b.IsValid() || a.Compare(b) > 0 || gw.Compare(a) >= 0 && gw.Compare(b) <= 0 {
		return errors.New("DHCP 起止地址须在同一网段内，且不能包含网关、网络地址或广播地址")
	}
	return nil
}

func (s NetworkSpec) network(name, id string) (VMNetwork, error) {
	if err := s.validate(); err != nil {
		return VMNetwork{}, err
	}
	if !netAlias(name) || !uuid.MatchString(id) {
		return VMNetwork{}, errors.New("网络名以小写字母开头，最多 31 位，不可使用 default 或 passt")
	}
	return VMNetwork{Name: name, UUID: id, Bridge: netBridge(id), Mode: s.Mode, Subnet: s.Subnet, Gateway: s.Gateway, Start: s.Start, End: s.End}, nil
}
func (n VMNetwork) definition() (string, error) {
	if expect, err := n.spec().network(n.Name, n.UUID); err != nil || n.identity() != expect {
		return "", errVMNetwork
	}
	p, _ := netip.ParsePrefix(n.Subnet)
	var out strings.Builder
	fmt.Fprintf(&out, `<network><name>%s</name><uuid>%s</uuid><bridge name="%s" stp="on" delay="0"/>`, netName(n.Name), n.UUID, n.Bridge)
	if n.Mode != "isolated" {
		fmt.Fprintf(&out, `<forward mode="%s"/>`, n.Mode)
	} else {
		out.WriteString(`<dns enable="no"/>`)
	}
	fmt.Fprintf(&out, `<ip address="%s" prefix="%d">`, n.Gateway, p.Bits())
	if n.Start != "" {
		fmt.Fprintf(&out, `<dhcp><range start="%s" end="%s"/></dhcp>`, n.Start, n.End)
	}
	out.WriteString("</ip></network>")
	return out.String(), nil
}
func (m *Machine) networkList(ctx context.Context) *VMNetworkList {
	bridges, ips := vmHostLinks()
	set := &VMNetworkList{Passt: available("/usr/bin/passt"), Bridges: bridges, Addresses: ips}
	names := []string{"default"}
	files, err := filepath.Glob(m.networkRecord("*"))
	if err != nil || len(files) > maxSubnets {
		set.Warnings = append(set.Warnings, "虚拟网络记录异常")
		return set
	}
	for _, file := range files {
		names = append(names, strings.TrimSuffix(strings.TrimPrefix(filepath.Base(file), "vnet-"), ".json"))
	}
	for _, name := range names {
		n, e := m.inspectNetwork(ctx, name)
		if e != nil {
			set.Warnings = append(set.Warnings, name+" · "+e.Error())
			continue
		}
		set.Items = append(set.Items, n)
	}
	return set
}
func validateSubnetSet(n VMNetwork, list []VMNetwork, addrs []net.Addr) error {
	if err := n.spec().validate(); err != nil {
		return err
	}
	p, _ := netip.ParsePrefix(n.Subnet)
	for _, old := range list {
		q, err := netip.ParsePrefix(old.Subnet)
		if err != nil {
			return errVMNetwork
		}
		if old.UUID == n.UUID {
			continue
		}
		if old.Name == n.Name || old.Bridge == n.Bridge || p.Overlaps(q) {
			return fmt.Errorf("网络名称、网桥或网段与 %s 冲突", old.Name)
		}
	}
	return checkVMSubnet(n.Subnet, addrs)
}

func (m *Machine) netDefine(ctx context.Context, n VMNetwork) error {
	doc, err := n.definition()
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(m.db, ".net-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(doc)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	_, err = m.virsh(ctx, "net-define", file.Name(), "--validate")
	return err
}

// Only a stopped, explicitly managed network can be edited. libvirt
// owns its live state. Port counts and revision tokens are checked again
// on every mutation. Default and third-party networks cannot be deleted.
func (m *Machine) defineNetwork(ctx context.Context, r Request) (Reply, error) {
	if !netAlias(r.Name) {
		return Reply{}, errors.New("请为自建网络指定独立名称，默认网络不可编辑或删除")
	}
	file := m.networkRecord(r.Name)
	var old VMNetwork
	var err error
	if r.Action != "create" {
		if old, err = m.inspectNetwork(ctx, r.Name); err != nil {
			return Reply{}, err
		}
		if old.Token != r.Token || r.Token == "" {
			return Reply{}, errPlan
		}
		if old.Active || old.Ports > 0 {
			return Reply{}, errors.New("请先断开使用此网络的虚拟机并停止网络")
		}
		if r.Action == "delete" {
			if old.Autostart {
				return Reply{}, errors.New("删除前请关闭此网络的开机启动")
			}
			if err = m.eachVM(func(v VM) error {
				for _, a := range v.adapters() {
					if a.Source == "vnet:"+r.Name {
						return fmt.Errorf("虚拟机 %s 仍配置此网络，请先更换网卡连接", v.Name)
					}
				}
				return nil
			}); err != nil {
				return Reply{}, err
			}
			if _, err = m.virsh(ctx, "net-undefine", old.UUID); err != nil {
				return Reply{}, err
			}
			return Reply{}, os.Remove(file)
		}
	}
	if r.Network == nil || r.Action != "create" && r.Action != "edit" {
		return Reply{}, errVMNetwork
	}
	id := old.UUID
	if id == "" {
		id = newID()
	}
	next, err := r.Network.network(r.Name, id)
	if err != nil {
		return Reply{}, err
	}
	if r.Action == "create" {
		if err = absent(file); err != nil {
			return Reply{}, errors.New("网络同名记录已存在")
		}
		names, e := m.virsh(ctx, "net-list", "--all", "--name")
		if e != nil || slices.Contains(strings.Fields(names), netName(r.Name)) {
			return Reply{}, errors.New("无法确认 libvirt 名称可用")
		}
	}
	list := m.networkList(ctx)
	if len(list.Warnings) > 0 {
		return Reply{}, fmt.Errorf("先核对其他网络的范围：%s", list.Warnings[0])
	}
	if r.Action == "create" && len(list.Items) >= maxSubnets+1 {
		return Reply{}, errors.New("最多 16 个自建网络")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return Reply{}, err
	}
	if err = validateSubnetSet(next, list.Items, addrs); err != nil {
		return Reply{}, err
	}
	if err = m.netDefine(ctx, next); err != nil {
		return Reply{}, fmt.Errorf("注册虚拟网络失败：%w", err)
	}
	// Keep the old definition if durable local publication fails.
	if err = secure.Save(file, next); err != nil {
		var saved VMNetwork
		if secure.Load(file, &saved) == nil && saved == next {
			return Reply{}, err
		}
		if old.UUID != "" {
			return Reply{}, errors.Join(err, m.netDefine(context.Background(), old))
		}
		_, rollback := m.virsh(context.Background(), "net-undefine", next.UUID)
		return Reply{}, errors.Join(err, rollback)
	}
	result, err := m.inspectNetwork(ctx, r.Name)
	if err != nil {
		return Reply{}, fmt.Errorf("已提交，回读配置失败：%w", err)
	}
	return Reply{VMNetwork: &result}, nil
}
