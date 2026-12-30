package host

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFirewallStructuredBatch(t *testing.T) {
	p := FirewallPolicy{Default: "drop"}
	s, err := p.batch(nil)
	if err != nil || s != "destroy table inet "+fwTable+"\n" {
		t.Fatal(s, err)
	}
	p.Enabled = true
	p.Rules = []FirewallRule{{"drop", "0.0.0.0/0", "any", 0, 0}, {"accept", "2001:db8::1", "udp", 1001, 1005}, {"drop", "", "tcp", 22, 0}}
	s, err = p.batch([]int{443, 10443, 11443})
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

func TestFirewallFollowsBoundHTTPSListener(t *testing.T) {
	m := new(Machine)
	for _, p := range []int{0, 1, 22, 80, 1023, 2022, 65536} {
		if validListener(p) {
			t.Fatal("invalid listener", p)
		}
	}
	for _, p := range []int{443, 8443, 9443, 10443, 15001, 65535} {
		if !validListener(p) {
			t.Fatal("invalid fallback", p)
		}
		m.fw.listener = p
		m.fw.trial = 12443
		m.fw.until = time.Now().Add(time.Minute)
		got := m.managementPorts()
		if !slices.Contains(got, 443) || !slices.Contains(got, p) || !slices.Contains(got, 12443) {
			t.Fatal(got)
		}
		m.fw.until = time.Now().Add(-time.Second)
		got = m.managementPorts()
		if slices.Contains(got, 12443) || !slices.Contains(got, p) {
			t.Fatal(got)
		}
	}
	m.fw.listener = 443
	if got := m.managementPorts(); !slices.Equal(got, []int{443}) {
		t.Fatal("retired port open", got)
	}
}
