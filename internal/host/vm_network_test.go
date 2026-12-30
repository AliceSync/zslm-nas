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
	if m.networkReady(ctx, VM{Network: true}) == nil {
		t.Fatal("live network changed")
	}
	r.altered = false
	if action("disable", status().Token) != nil || action("stop", status().Token) != nil || status().Active {
		t.Fatal("disable and stop")
	}
	if m.networkReady(ctx, VM{Network: true}) == nil || m.networkReady(ctx, VM{}) != nil {
		t.Fatal("offline guest")
	}
	want := []string{"net-autostart " + labNetID, "net-autostart " + labNetID + " --disable", "net-destroy " + labNetID}
	if !slices.Equal(r.calls, want) {
		t.Fatal(r.calls)
	}
}
