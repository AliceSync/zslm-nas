package host

import (
	"context"
	"net"
	"os"
	"path/filepath"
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
	p.Rules = []FirewallRule{{Action: "drop", Source: "0.0.0.0/0", Protocol: "any", Port: 0, End: 0}, {Action: "accept", Source: "2001:db8::1", Protocol: "udp", Port: 1001, End: 1005}, {Action: "drop", Source: "", Protocol: "tcp", Port: 22, End: 0}}
	s, err = p.batch([]int{80, 443, 10443, 11443})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"policy drop;", "22, 80, 443, 10443, 11443", "ip6 saddr 2001:db8::1/128 udp dport 1001-1005 counter accept"} {
		if !strings.Contains(s, x) {
			t.Fatal(s)
		}
	}
	if strings.Contains(s, "flush") || strings.Index(s, "tcp dport {") > strings.Index(s, "0.0.0.0/0") || strings.Contains(s, "forward") {
		t.Fatal(s)
	}
	for _, r := range []FirewallRule{
		{Action: "drop", Source: "", Protocol: "any", Port: 0, End: 0}, {Action: "accept", Source: "0.0.0.0/0;", Protocol: "tcp", Port: 1, End: 0}, {Action: "drop", Source: "fe80::1%eth0", Protocol: "any", Port: 0, End: 0},
		{Action: "drop", Source: "10.0.0.1/24", Protocol: "any", Port: 0, End: 0}, {Action: "accept", Source: "::ffff:10.1.1.1", Protocol: "any", Port: 0, End: 0},
		{Action: "drop", Source: "::/0", Protocol: "any", Port: 1, End: 0}, {Action: "drop", Source: "", Protocol: "other", Port: 5, End: 6}, {Action: "drop", Source: "", Protocol: "tcp", Port: 5, End: 4},
		{Action: "drop", Source: "", Protocol: "tcp", Port: 0, End: 4}, {Action: "drop", Source: "", Protocol: "udp", Port: 0, End: 0}, {Action: "bad", Source: "", Protocol: "udp", Port: 53, End: 0},
		{Action: "accept", Source: "::1", Protocol: "udp", Port: 100, End: 65536}, {Action: "accept", Source: "::1", Protocol: "udp", Port: -1, End: 0},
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

func bidirectional() FirewallPolicy {
	return FirewallPolicy{Enabled: true, Default: "drop", Output: true, OutputDefault: "drop",
		Groups: []AddressGroup{{Name: "lan", Addresses: []string{"192.168.1.0/24", "10.0.0.1"}}},
		Rules: []FirewallRule{
			{Action: "accept", Source: "@lan", Protocol: "tcp", Device: "enp0s3", Port: 445, Log: true},
			{Direction: "output", Protocol: "tcp", Destination: "@lan", Sport: 1010, SportEnd: 1030, Port: 443, Log: true, Action: "accept"},
			{Direction: "output", Protocol: "udp", Device: "eth0", Destination: "2001:db8::/32", Port: 53, Action: "accept"},
			{Direction: "output", Protocol: "icmp", Action: "drop"},
		}}
}

func TestBidirectionalFirewall(t *testing.T) {
	p := bidirectional()
	batch, e := p.batch([]int{20443, 20080})
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"chain output", "tcp sport { 22, 443, 20080, 20443 } tcp flags & ack == ack accept", "ip saddr @zgroup_1", "tcp sport 1010-1030 tcp dport 443 counter accept", "oifname \"eth0\" ip6 daddr 2001:db8::/32", "limit rate 4/minute", "ct state established,related accept", "udp sport 546 udp dport 547"} {
		if !strings.Contains(batch, v) {
			t.Fatalf("missing %s\n%s", v, batch)
		}
	}
	for _, bad := range []FirewallRule{
		{Direction: "forward", Action: "drop", Source: "10.0.0.1", Protocol: "any"},
		{Direction: "output", Action: "accept", Source: "@lan", Destination: "::1", Protocol: "tcp"},
		{Action: "accept", Device: "en0;exit", Protocol: "udp"},
		{Action: "drop", Device: "lo", Protocol: "any"},
		{Action: "accept", Source: "@missing", Protocol: "any"},
		{Action: "drop", Sport: 65536, Protocol: "tcp"},
		{Action: "drop", Sport: 1, Protocol: "ipv6-icmp"},
	} {
		x := p
		x.Rules = []FirewallRule{bad}
		if _, e = x.batch(nil); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	p.Groups[0].Addresses = append(p.Groups[0].Addresses, "192.168.1.42")
	if _, e = p.batch(nil); e == nil {
		t.Fatal("group overlaps")
	}
}

// Run only via unshare --user --map-root-user --net as an unprivileged user,
// never against the host network. This is an opt-in kernel integration test.
func TestIsolatedFirewallKernel(t *testing.T) {
	if os.Getenv("ZSLM_LAB_NETNS") != "1" {
		t.Skip("new network namespace required")
	}
	uid, e := os.ReadFile("/proc/self/uid_map")
	if e != nil || len(strings.Fields(string(uid))) != 3 || strings.Fields(string(uid))[1] == "0" || strings.Fields(string(uid))[2] != "1" {
		t.Fatal("non-root user namespace required")
	}
	a, e := os.Stat("/proc/self/fd/3")
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.Stat("/proc/self/ns/net")
	if e != nil || os.SameFile(a, b) {
		t.Fatal("must run in a fresh, isolated network namespace")
	}
	ctx := context.Background()
	m := &Machine{db: t.TempDir(), r: commands{}}
	test := func(action, token string, p *FirewallPolicy) *FirewallStatus {
		t.Helper()
		reply, e := m.firewall(ctx, Request{Op: "firewall", Action: action, Token: token, Firewall: p})
		if e != nil {
			t.Fatal(e)
		}
		s := reply.Firewall
		if s.Warning != "" {
			t.Fatal(s.Warning)
		}
		return s
	}
	before := test("", "", nil)
	// Synthesise one local egress attempt on a dummy device. This netns has
	// no route or interface to any other system.
	run := func(bin string, args ...string) string {
		t.Helper()
		b, e := m.r.run(ctx, time.Second*3, nil, bin, args...)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	run(nft, "add", "table", "inet", "untouched_lab")
	run("/usr/sbin/ip", "link", "add", "dev", "test0", "type", "dummy")
	run("/usr/sbin/ip", "address", "add", "192.0.2.1/24", "dev", "test0")
	run("/usr/sbin/ip", "link", "set", "test0", "up")
	p := bidirectional()
	p.Rules = append(p.Rules, FirewallRule{Action: "drop", Protocol: "udp", Port: 5353, Direction: "output", Device: "test0", Destination: "192.0.2.2"})
	active := test("save", before.Token, &p)
	if active.Trial == nil || !active.Active || len(active.Hits) != 5 {
		t.Fatalf("bad trial %+v", active)
	}
	if _, e = os.Stat(filepath.Join(m.db, "firewall.json")); !os.IsNotExist(e) {
		t.Fatal("trial persisted early")
	}
	conn, e := net.Dial("udp4", "192.0.2.2:5353")
	if e != nil {
		t.Fatal(e)
	}
	_, _ = conn.Write([]byte("test"))
	conn.Close()
	if hits := test("", "", nil).Hits[4]; hits.Packets != 1 || hits.Bytes == 0 {
		t.Fatalf("counter mismatch %+v", hits)
	}
	bnd := ports.Bindings{HTTP: 18080, HTTPS: 18443, TrialHTTP: 28080, TrialHTTPS: 28443, Until: time.Now().Add(time.Minute).UnixMilli()}
	if e = m.refreshEntrance(ctx, active.FirewallPolicy, bnd); e != nil {
		t.Fatal(e)
	}
	table := run(nft, "list", "table", "inet", fwTable)
	for _, port := range []string{"18080", "18443", "28080", "28443"} {
		if !strings.Contains(table, port) {
			t.Fatal(table)
		}
	}
	m.rollbackFirewall(active.Trial.ID)
	run(nft, "list", "table", "inet", "untouched_lab")
	if test("", "", nil).Active {
		t.Fatal("rollback failed")
	}
	trial := test("save", before.Token, &p)
	saved := test("keep", trial.Trial.ID, nil)
	if saved.Trial != nil || !saved.Active {
		t.Fatal("not saved")
	}
	p.OutputDefault = "accept"
	changed := test("save", saved.Token, &p)
	if changed.Trial == nil {
		t.Fatal("no trial")
	}
	m.finishTrial()
	m.restoreFirewall(ctx)
	recovered := test("", "", nil)
	if recovered.OutputDefault != "drop" || !recovered.Active {
		t.Fatal("restart did not restore saved policy")
	}
	p.Enabled = false
	disable := test("save", recovered.Token, &p)
	if disable.Active || disable.Trial == nil {
		t.Fatal("disable trial failed")
	}
	if !test("restore", disable.Trial.ID, nil).Active {
		t.Fatal("restore failed")
	}
}
