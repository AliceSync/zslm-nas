package host

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMultiNICBoundaries(t *testing.T) {
	const mac = "02:00:00:00:00:10"
	items := []InterfaceStatus{{MAC: mac, Driver: "virtio_net", Token: "one"}, {MAC: mac, Driver: "virtio_net", Token: "two"}, {MAC: "02:00:00:00:00:12", Driver: "virtio_net", Token: "three"}}
	rejectAmbiguousLinks(items)
	if items[0].Token != "" || items[1].Blocked == "" || items[2].Token != "three" {
		t.Fatal(items)
	}
	doc, err := (LinkConfig{Mode: "static", Address: "10.71.0.5/24"}).document(mac)
	if err != nil || strings.Contains(string(doc), "Gateway=") || !strings.Contains(string(doc), "RequiredForOnline=no") {
		t.Fatal(string(doc), err)
	}
	if filepath.Base(linkTrial) >= filepath.Base(savedLink(mac)) || savedLink(mac) >= primaryLink || primaryLink >= spareLink {
		t.Fatal("unexpected networkd precedence")
	}
}

func TestLinkConfiguration(t *testing.T) {
	mac := "02:00:00:00:00:10"
	for _, c := range []LinkConfig{{Mode: "dhcp", IPv6: true, MTU: 1500, Metric: 321, DNS: []string{"192.0.2.2", "2001:db8::1"}}, {Mode: "static", Address: "10.1.2.3/24", Gateway: "10.1.2.1", Metric: 55}, {Mode: "static", Address: "10.0.0.0/31", Gateway: "10.0.0.1"}} {
		doc, e := c.document(mac)
		if e != nil || !strings.Contains(string(doc), "MACAddress="+mac+"\n") || !reflect.DeepEqual(c, parseLinkConfig(string(doc))) {
			t.Fatalf("%v %v %s", c, e, doc)
		}
		if _, e = c.document(mac + "\n[Network]"); e == nil {
			t.Fatal("invalid MAC accepted")
		}
	}
	for _, c := range []LinkConfig{{Mode: "auto"}, {Mode: "dhcp", Gateway: "10.0.0.1"}, {Mode: "dhcp", DNS: []string{"::1"}}, {Mode: "dhcp", DNS: []string{"2001:db8::1"}}, {Mode: "dhcp", MTU: 10000}, {Mode: "dhcp", Metric: -1}, {Mode: "static", Address: "127.0.0.1/8"}, {Mode: "static", Address: "10.0.0.255/24"}, {Mode: "static", Address: "10.0.0.0/24"}, {Mode: "static", Address: "10.0.0.1/24", Gateway: "10.0.1.254"}, {Mode: "static", Address: "10.0.0.1/24", Gateway: "10.0.0.1"}, {Mode: "static", Address: "10.0.0.1/24\n[Match]"}} {
		if c.validate() == nil {
			t.Fatalf("invalid link %v", c)
		}
	}
}
func TestConfirmLinkOnNewLocalAddress(t *testing.T) {
	item := InterfaceStatus{Name: "eth0", MAC: "02:00:00:01:02:03", Up: true, Addresses: []string{"10.0.0.1/24", "10.0.0.2/24"}}
	trial := LinkTrial{Name: item.Name, MAC: item.MAC, Ready: true, Until: time.Now().Add(time.Minute), Origin: "10.0.0.1", Config: LinkConfig{Mode: "static", Address: "10.0.0.2/24"}}
	if verifyTrial(&trial, item, "10.0.0.2") != nil || verifyTrial(&trial, item, "10.0.0.1") == nil || verifyTrial(&trial, item, "") == nil {
		t.Fatal("bound to wrong listener")
	}
	for _, mutate := range []func(*LinkTrial){func(t *LinkTrial) { t.Ready = false }, func(t *LinkTrial) { t.MAC = "" }, func(t *LinkTrial) { t.Until = time.Now() }} {
		bad := trial
		mutate(&bad)
		if verifyTrial(&bad, item, "10.0.0.2") == nil {
			t.Fatal("invalid trial accepted")
		}
	}
}
