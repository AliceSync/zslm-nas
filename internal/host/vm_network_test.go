package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

const labNetID = "d987d91e-1bca-4359-b5ee-1d195a5c86bc"
const labNetworkXML = `<network><name>default</name><uuid>` + labNetID + `</uuid>
<forward mode='nat'/><bridge name='virbr0' stp='on'/>
<ip address='192.168.122.1' netmask='255.255.255.0'><dhcp>
<range start='192.168.122.2' end='192.168.122.254'/></dhcp></ip></network>`

type networkRunner struct {
	active, auto bool
	ports        string
	altered      bool
	calls        []string
}

func (r *networkRunner) info() string {
	yn := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	return fmt.Sprintf("Name:    default\nUUID: %s\nActive:   %s\nPersistent: yes\nAutostart: %s\nBridge: virbr0\n", labNetID, yn(r.active), yn(r.auto))
}

func (r *networkRunner) run(_ context.Context, _ time.Duration, _ io.Reader, cmd string, args ...string) ([]byte, error) {
	if cmd != virsh || len(args) < 4 || !slices.Equal(args[:2], []string{"--connect", "qemu:///system"}) {
		return nil, errors.New("expected local libvirt")
	}
	op := strings.Join(args[2:], " ")
	switch op {
	case "net-info default":
		return []byte(r.info()), nil
	case "net-dumpxml default --inactive":
		return []byte(labNetworkXML), nil
	case "net-dumpxml " + labNetID:
		if r.altered {
			return []byte(strings.ReplaceAll(labNetworkXML, "mode='nat'", "mode='route'")), nil
		}
		return []byte(labNetworkXML), nil
	case "net-port-list " + labNetID + " --uuid":
		return []byte(r.ports), nil
	case "net-destroy " + labNetID:
		r.active = false
	case "net-autostart " + labNetID:
		r.auto = true
	case "net-autostart " + labNetID + " --disable":
		r.auto = false
	default:
		return nil, errors.New("unexpected command " + op)
	}
	r.calls = append(r.calls, op)
	return nil, nil
}

func TestNetworkIdentityAndAddressConflict(t *testing.T) {
	info := new(networkRunner).info()
	n, err := parseVMNetwork(info, labNetworkXML)
	if err != nil || n.Subnet != "192.168.122.0/24" || n.Active || n.Autostart || n.UUID != labNetID {
		t.Fatal(n, err)
	}
	for _, bad := range []string{
		strings.ReplaceAll(labNetworkXML, "default", "lan"),
		strings.ReplaceAll(labNetworkXML, "nat", "bridge"),
		strings.ReplaceAll(labNetworkXML, "192.168.122.1", "203.0.113.2"),
		strings.ReplaceAll(labNetworkXML, "255.255.255.0", "255.0.255.0"),
		strings.ReplaceAll(labNetworkXML, "virbr0", "eth0"),
		strings.ReplaceAll(labNetworkXML, labNetID, newID()),
		strings.ReplaceAll(labNetworkXML, "</network>", "<ip address='10.0.0.1'/></network>"),
	} {
		if _, err = parseVMNetwork(info, bad); err == nil {
			t.Fatal("accepted changed network", bad)
		}
	}
	for _, bad := range []string{"Name: default", strings.Replace(info, "yes", "no", 1), strings.Replace(info, "Active:", "Unexpected:", 1)} {
		if _, err = parseVMNetwork(bad, labNetworkXML); err == nil {
			t.Fatal("accepted ambiguous network", bad)
		}
	}
	for ip, want := range map[string]bool{"192.168.122.6/32": false, "192.168.239.3/16": false, "192.168.121.9/24": true, "fe80::1/64": true} {
		_, block, _ := net.ParseCIDR(ip)
		if err = checkVMSubnet(n.Subnet, []net.Addr{block}); (err == nil) != want {
			t.Error(ip, err)
		}
	}
	n.Token = "private"
	req := Request{Name: "default", Action: "start", Token: "private"}
	next, args, err := n.change(req)
	if err != nil || !next.Active || !slices.Equal(args, []string{"net-start", labNetID}) {
		t.Fatal(next, args, err)
	}
	req.Name = "other"
	if _, _, err = n.change(req); err == nil {
		t.Fatal("external network requested")
	}
}

func TestVMNetworkLifecycle(t *testing.T) {
	r := &networkRunner{active: true}
	m := &Machine{r: r}
	ctx := t.Context()
	status := func() VMNetwork {
		t.Helper()
		reply, err := m.Do(ctx, Request{Op: "vm-network"})
		if err != nil || reply.VMNetwork == nil {
			t.Fatal(err)
		}
		return *reply.VMNetwork
	}
	action := func(which, token string) error {
		_, err := m.Do(ctx, Request{Op: "vm-network", Name: "default", Action: which, Token: token})
		return err
	}
	first := status()
	if action("enable", first.Token) != nil || !status().Autostart {
		t.Fatal("enable")
	}
	if action("stop", first.Token) == nil || action("delete", status().Token) == nil {
		t.Fatal("stale or invalid action")
	}
	busy := status()
	r.ports = newID()
	if action("stop", busy.Token) == nil || !errors.Is(action("stop", status().Token), errVMPorts) {
		t.Fatal("port protection")
	}
	r.ports = ""
	r.altered = true
	if m.networkReady(ctx, VM{Network: true, NIC: "virtio"}) == nil {
		t.Fatal("live network changed")
	}
	r.altered = false
	if action("disable", status().Token) != nil || action("stop", status().Token) != nil || status().Active {
		t.Fatal("disable and stop")
	}
	if m.networkReady(ctx, VM{Network: true, NIC: "virtio"}) == nil || m.networkReady(ctx, VM{}) != nil {
		t.Fatal("offline guest")
	}
	want := []string{"net-autostart " + labNetID, "net-autostart " + labNetID + " --disable", "net-destroy " + labNetID}
	if !slices.Equal(r.calls, want) {
		t.Fatal(r.calls)
	}
}

func TestSubnetsModeIdentityAndDHCP(t *testing.T) {
	base := NetworkSpec{Mode: "nat", Subnet: "10.21.2.0/24", Gateway: "10.21.2.1", Start: "10.21.2.20", End: "10.21.2.30"}
	for _, mode := range []string{"nat", "isolated", "route"} {
		spec := base
		spec.Mode = mode
		n, e := spec.network("lab", labNetID)
		if e != nil {
			t.Fatal(e)
		}
		info := strings.ReplaceAll(strings.ReplaceAll(new(networkRunner).info(), "default", "zslmnas-lab"), "virbr0", n.Bridge)
		xml, e := n.definition()
		if e != nil {
			t.Fatal(e)
		}
		if got, e := parseNetwork(info, xml, "lab"); e != nil || got != n {
			t.Fatal(got, n, e, xml)
		}
		if (mode == "isolated") == strings.Contains(xml, "<forward") {
			t.Fatal(xml)
		}
		if _, e := parseNetwork(info, strings.Replace(xml, n.End, "10.21.2.255", 1), "lab"); e == nil {
			t.Fatal("illegal lease")
		}
		if _, e := parseNetwork(info, strings.Replace(xml, "</dhcp>", `<host ip="10.21.2.7"/></dhcp>`, 1), "lab"); e == nil {
			t.Fatal("external lease")
		}
		other, _ := base.network("other", newID())
		if validateSubnetSet(n, []VMNetwork{other}, nil) == nil {
			t.Fatal("same subnet")
		}
	}
	for _, f := range []func(*NetworkSpec){
		func(n *NetworkSpec) { n.Mode = "direct" }, func(n *NetworkSpec) { n.Subnet = "10.21.2.2/24" },
		func(n *NetworkSpec) { n.Subnet = "192.0.2.0/24" }, func(n *NetworkSpec) { n.Start = "10.21.2.1" },
		func(n *NetworkSpec) { n.Start = n.End + ";" }, func(n *NetworkSpec) { n.Start = "" }, func(n *NetworkSpec) { n.End = "10.21.2.14" },
		func(n *NetworkSpec) { n.Gateway = "10.21.2.22" }, func(n *NetworkSpec) { n.Gateway = "10.21.2.255" },
		func(n *NetworkSpec) { n.Gateway = "10.21.2.0" }, func(n *NetworkSpec) { n.Start = "10.20.2.2" },
	} {
		s := base
		f(&s)
		if s.validate() == nil {
			t.Fatal("unexpected spec", s)
		}
	}
	for _, name := range []string{"", "default", "passt", "--external", "../lab", "a b", "<node>"} {
		if _, err := base.network(name, labNetID); err == nil {
			t.Fatal("invalid custom network name", name)
		}
	}
}
func TestAdapterAndForwardValidation(t *testing.T) {
	v := sampleGuest()
	v.Network = true
	v.Link = "vnet:lan"
	v.ExtraNICs = []VMAdapter{{2, "bridge:br0", "virtio"}, {4, "passt", "e1000e"}}
	f := Forward{Address: "127.0.0.1", Protocol: "tcp", Listen: 8098, Guest: 443}
	v.Forwards = []Forward{f}
	xml, e := domainXML(v, "/img/a", "/vol")
	if e != nil || verifySources(v, xml, "/img/a", "/vol") != nil {
		t.Fatal(e, xml)
	}
	for _, key := range []string{`address="127.0.0.1"`, `start="8098"`, `to="443"`, `type="passt"`, `network="zslmnas-lan"`, `bridge="br0"`, v.ExtraNICs[0].mac(v.UUID)} {
		if !strings.Contains(xml, key) || verifySources(v, strings.Replace(xml, key, "changed", 1), "/img/a", "/vol") == nil {
			t.Fatal("unmanaged change", key)
		}
	}
	for _, mutate := range []func(*VM){
		func(g *VM) { g.Link = "bridge:virbr0" }, func(g *VM) { g.Link = "vnet:../x" },
		func(g *VM) { g.Link = "bridge:br0" }, func(g *VM) { g.Link = "default\\" },
		func(g *VM) { g.Forwards[0].Address = "0.0.0.0" }, func(g *VM) { g.Forwards[0].Protocol = "TCP ;" },
		func(g *VM) { g.Forwards[0].Guest = 0 }, func(g *VM) { g.Forwards[0].Listen = 22 },
		func(g *VM) { g.Forwards[0].Listen = 2022 }, func(g *VM) { g.Forwards = append(g.Forwards, f) },
		func(g *VM) { g.ExtraNICs = g.ExtraNICs[:1] }, func(g *VM) { g.ExtraNICs[0].Slot = 1 },
	} {
		g := v
		g.ExtraNICs = slices.Clone(g.ExtraNICs)
		g.Forwards = slices.Clone(g.Forwards)
		mutate(&g)
		if g.validLinks() == nil {
			t.Fatal("invalid NIC", g)
		}
	}
	ips := []string{"127.0.0.1"}
	other := v
	other.UUID = newID()
	if checkPortBindings(v, ips, 443, nil) != nil || checkPortBindings(v, nil, 443, nil) == nil || checkPortBindings(v, ips, 8098, nil) == nil || checkPortBindings(v, ips, 443, []VM{other}) == nil {
		t.Fatal("binding guard")
	}
}

func TestPasstGatewayAndUnexpectedOverrides(t *testing.T) {
	route := defaultRoute{Dev: "enp0s3", Gateway: "10.0.2.2"}
	if !gatewayAvailable([]defaultRoute{route}) {
		t.Fatal("missing gateway")
	}
	for _, r := range []defaultRoute{{}, {Dev: "enp0s3"}, {Dev: "enp0s3", Gateway: "0.0.0.0"}, {Dev: "enp0s3", Gateway: "2001:db8::1"}, {Dev: "enp0s3", Gateway: "192.0.2.1", Flags: []string{"linkdown"}}} {
		if gatewayAvailable([]defaultRoute{r}) {
			t.Fatal("invalid route accepted", r)
		}
	}
	v := sampleGuest()
	v.Network, v.Link = true, "passt"
	xml, e := domainXML(v, "/img/test", "/vol")
	if e != nil || verifySources(v, xml, "/img/test", "/vol") != nil {
		t.Fatal("expected managed NIC", e)
	}
	for _, item := range []string{`<ip address="10.0.0.1"/>`, `<script path="/arbitrary"/>`, `<downscript path="/arbitrary"/>`, `<filterref filter="external"/>`, `<virtualport type="openvswitch"/>`, `<portForward proto="tcp"><range start="5000"/></portForward>`} {
		if verifySources(v, strings.Replace(xml, "</interface>", item+"</interface>", 1), "/img/test", "/vol") == nil {
			t.Fatal("unexpected NIC override", item)
		}
	}
}
