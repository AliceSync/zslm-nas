package host

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/ports"
)

func TestFirewallStructuredBatch(t *testing.T) {
	p := FirewallPolicy{Default: "drop"}
	s, err := p.batch(nil)
	if err != nil || s != "destroy table inet "+fwTable+"\n" {
		t.Fatal(s, err)
	}
	p.Enabled = true
	p.Rules = []FirewallRule{{"drop", "0.0.0.0/0", "any", 0, 0}, {"accept", "2001:db8::1", "udp", 1001, 1005}, {"drop", "", "tcp", 22, 0}}
	s, err = p.batch([]int{80, 443, 10443, 11443})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"policy drop;", "22, 80, 443, 10443, 11443", "ip6 saddr 2001:db8::1/128 udp dport 1001-1005 accept"} {
		if !strings.Contains(s, x) {
			t.Fatal(s)
		}
	}
	if strings.Contains(s, "flush") || strings.Index(s, "tcp dport {") > strings.Index(s, "0.0.0.0/0") || strings.Contains(s, "forward") {
		t.Fatal(s)
	}
	for _, r := range []FirewallRule{
		{"drop", "", "any", 0, 0}, {"accept", "0.0.0.0/0;", "tcp", 1, 0}, {"drop", "fe80::1%eth0", "any", 0, 0},
		{"drop", "10.0.0.1/24", "any", 0, 0}, {"accept", "::ffff:10.1.1.1", "any", 0, 0},
		{"drop", "::/0", "any", 1, 0}, {"drop", "", "other", 5, 6}, {"drop", "", "tcp", 5, 4},
		{"drop", "", "tcp", 0, 4}, {"drop", "", "udp", 0, 0}, {"bad", "", "udp", 53, 0},
		{"accept", "::1", "udp", 100, 65536}, {"accept", "::1", "udp", -1, 0},
	} {
		if _, err := r.expression(); err == nil {
			t.Fatal("accepted", r)
		}
	}
	p.Rules = append(p.Rules, p.Rules[0])
	if _, err = p.batch(nil); err == nil {
		t.Fatal("duplicate conditions")
	}
}

func TestFirewallFollowsBothListeners(t *testing.T) {
	m := new(Machine)
	now := time.Now()
	for _, p := range []int{0, 1, 22, 80, 1023, 2022, 65536} {
		if (ports.Bindings{HTTPS: p}).Valid(now) {
			t.Fatal(p)
		}
	}
	for _, p := range []int{443, 8443, 9443, 10443, 15001, 65535} {
		b := ports.Bindings{HTTPS: p, HTTP: 8081, TrialHTTPS: 12443, TrialHTTP: 18080, Until: now.Add(time.Minute).UnixMilli()}
		if !b.Valid(now) {
			t.Fatal(b)
		}
		m.fw.ports = b
		list := m.managementPorts()
		for _, v := range []int{22, 443, p, 8081, 12443, 18080} {
			if !slices.Contains(list, v) {
				t.Fatal(list)
			}
		}
		if slices.Contains(list, 80) {
			t.Fatal("retired HTTP port protected", list)
		}
		m.fw.ports.Until = now.Add(-time.Second).UnixMilli()
		list = m.managementPorts()
		if slices.Contains(list, 18080) || slices.Contains(list, 12443) || !slices.Contains(list, 8081) || !slices.Contains(list, p) {
			t.Fatal(list)
		}
	}
	m.fw.ports = ports.Bindings{HTTPS: 443, HTTP: 80}
	if list := m.managementPorts(); !slices.Equal(list, []int{22, 80, 443}) {
		t.Fatal(list)
	}
}
