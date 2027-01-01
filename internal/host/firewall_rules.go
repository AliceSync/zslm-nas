package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Only a closed vocabulary of structured matches reaches nft. This table
// never takes a forward hook or mutates Docker, libvirt or administrator tables.
type FirewallRule struct {
	Action      string `json:"action"`
	Source      string `json:"source,omitempty"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port,omitempty"`
	End         int    `json:"end,omitempty"`
	Direction   string `json:"direction,omitempty"`
	Destination string `json:"destination,omitempty"`
	Device      string `json:"device,omitempty"`
	Sport       int    `json:"sport,omitempty"`
	SportEnd    int    `json:"sportEnd,omitempty"`
	Log         bool   `json:"log,omitempty"`
}
type AddressGroup struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}
type FirewallPolicy struct {
	Enabled       bool           `json:"enabled"`
	Default       string         `json:"default"`
	InputOff      bool           `json:"inputOff,omitempty"`
	Output        bool           `json:"output,omitempty"`
	OutputDefault string         `json:"outputDefault,omitempty"`
	Groups        []AddressGroup `json:"groups,omitempty"`
	Rules         []FirewallRule `json:"rules"`
}
type FirewallStatus struct {
	FirewallPolicy
	Available bool                    `json:"available"`
	Protected []int                   `json:"protected"`
	Token     string                  `json:"token"`
	Active    bool                    `json:"active"`
	Warning   string                  `json:"warning,omitempty"`
	Trial     *FirewallTrial          `json:"trial,omitempty"`
	Hits      map[int]FirewallCounter `json:"hits,omitempty"`
}
type FirewallTrial struct {
	ID       string         `json:"id"`
	Until    time.Time      `json:"until"`
	Previous FirewallPolicy `json:"previous"`
}
type FirewallCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

var fwGroupName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,23}$`)
var fwDevice = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$`)

type fwSet struct {
	name   string
	family string
}

func groupSets(groups []AddressGroup) (map[string]fwSet, string, error) {
	if len(groups) > 24 {
		return nil, "", errors.New("最多支持 24 个地址组")
	}
	sets := map[string]fwSet{}
	var lines strings.Builder
	total := 0
	for i, g := range groups {
		key := "@" + g.Name
		total += len(g.Addresses)
		if !fwGroupName.MatchString(g.Name) || sets[key].name != "" || len(g.Addresses) < 1 || len(g.Addresses) > 64 || total > 384 {
			return nil, "", errors.New("地址组名称须唯一。每组 1 至 64 个地址，合计不超过 384 个")
		}
		name := "zgroup_" + strconv.Itoa(i+1)
		var prefixes []netip.Prefix
		var values []string
		family, ty := "ip", "ipv4_addr"
		for _, addr := range g.Addresses {
			p, e := cleanPrefix(addr)
			if e != nil {
				return nil, "", e
			}
			for _, prior := range prefixes {
				if p.Addr().Is4() != prior.Addr().Is4() || prior.Overlaps(p) {
					return nil, "", errors.New("同组地址须属于同一 IP 版本，且互不重叠")
				}
			}
			if !p.Addr().Is4() {
				family, ty = "ip6", "ipv6_addr"
			}
			prefixes = append(prefixes, p)
			values = append(values, p.String())
		}
		sets[key] = fwSet{"@" + name, family}
		fmt.Fprintf(&lines, " set %s { type %s; flags interval; elements = { %s }; }\n", name, ty, strings.Join(values, ", "))
	}
	return sets, lines.String(), nil
}
func (r FirewallRule) expression() (string, error) { return r.condition(nil) }
func (r FirewallRule) condition(sets map[string]fwSet) (string, error) {
	if r.Direction != "" && r.Direction != "input" && r.Direction != "output" {
		return "", errors.New("请选择入站或出站")
	}
	if r.Action != "accept" && r.Action != "drop" {
		return "", errors.New("规则动作只能是放行或丢弃")
	}
	if r.Protocol != "any" && r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "icmp" && r.Protocol != "ipv6-icmp" {
		return "", errors.New("不支持此协议")
	}
	var expr strings.Builder
	if r.Device != "" {
		if !fwDevice.MatchString(r.Device) || r.Device == "lo" {
			return "", errors.New("无效的网卡名称")
		}
		which := "iifname"
		if r.Direction == "output" {
			which = "oifname"
		}
		fmt.Fprintf(&expr, "%s %q ", which, r.Device)
	}
	family := ""
	if r.Protocol == "icmp" {
		family = "ip"
	} else if r.Protocol == "ipv6-icmp" {
		family = "ip6"
	}
	for _, field := range []struct{ k, v string }{{"saddr", r.Source}, {"daddr", r.Destination}} {
		if field.v == "" {
			continue
		}
		set := sets[field.v]
		if set.name == "" {
			if strings.HasPrefix(field.v, "@") {
				return "", errors.New("地址组不存在或仍被规则引用")
			}
			p, e := cleanPrefix(field.v)
			if e != nil {
				return "", e
			}
			set = fwSet{p.String(), "ip"}
			if !p.Addr().Is4() {
				set.family = "ip6"
			}
		}
		if family != "" && family != set.family {
			return "", errors.New("源、目标地址和协议的 IP 版本必须一致")
		}
		family = set.family
		fmt.Fprintf(&expr, "%s %s %s ", family, field.k, set.name)
	}
	for _, p := range []struct {
		which      string
		start, end int
	}{{"sport", r.Sport, r.SportEnd}, {"dport", r.Port, r.End}} {
		if p.start == 0 && p.end == 0 {
			continue
		}
		if p.start < 1 || p.start > 65535 || p.end < 0 || p.end > 65535 || p.end != 0 && p.end < p.start || r.Protocol != "tcp" && r.Protocol != "udp" {
			return "", errors.New("端口须在 1–65535 范围内，指定端口时请选择 TCP 或 UDP")
		}
		fmt.Fprintf(&expr, "%s %s %d", r.Protocol, p.which, p.start)
		if p.end > p.start {
			fmt.Fprintf(&expr, "-%d", p.end)
		}
		expr.WriteByte(' ')
	}
	if expr.Len() == 0 && r.Protocol != "icmp" && r.Protocol != "ipv6-icmp" {
		return "", errors.New("请指定地址、网卡或端口，全部流量请使用默认动作")
	}
	if r.Sport == 0 && r.Port == 0 && r.Protocol != "any" {
		fmt.Fprintf(&expr, "meta l4proto %s ", r.Protocol)
	}
	return expr.String(), nil
}

func (p FirewallPolicy) batch(protected []int) (string, error) {
	if p.Default != "drop" && p.Default != "accept" || p.OutputDefault != "" && p.OutputDefault != "drop" && p.OutputDefault != "accept" || len(p.Rules) > 128 || p.Enabled && p.InputOff && !p.Output {
		return "", errors.New("请检查默认动作和启用方向，最多 128 条规则")
	}
	sets, groups, e := groupSets(p.Groups)
	if e != nil {
		return "", e
	}
	var in, out strings.Builder
	seen := map[string]bool{}
	for i, r := range p.Rules {
		expr, err := r.condition(sets)
		if err != nil {
			return "", fmt.Errorf("第 %d 条规则有误，%w", i+1, err)
		}
		key := fmt.Sprint(r.Direction == "output", expr)
		if seen[key] {
			return "", fmt.Errorf("第 %d 条与此前规则匹配条件重复", i+1)
		}
		seen[key] = true
		lines := &in
		if r.Direction == "output" {
			lines = &out
		}
		// Rate limiting only gates logging, never the verdict.
		if r.Log {
			fmt.Fprintf(lines, "  %slimit rate 4/minute burst 3 packets log prefix \"zslm-fw-%d \" level info\n", expr, i+1)
		}
		fmt.Fprintf(lines, "  %scounter %s comment \"zslm-rule-%d\"\n", expr, r.Action, i+1)
	}
	const clear = "destroy table inet " + fwTable + "\n"
	if !p.Enabled {
		return clear, nil
	}
	ports := []int{22, 443}
	for _, port := range protected {
		if port == 22 {
			continue
		}
		if port != 443 && port != 80 && (port < 1024 || port > 65535 || port == 2022) {
			return "", errors.New("无效的网页端口")
		}
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = strconv.Itoa(port)
	}
	var table strings.Builder
	fmt.Fprintf(&table, "%stable inet %s {\n comment %q\n%s", clear, fwTable, fwOwner+revisionOf(p), groups)
	if !p.InputOff {
		fmt.Fprintf(&table, ` chain input {
  type filter hook input priority filter; policy %s;
  iifname "lo" accept
  tcp dport { %s } accept
  ct state established,related accept
  icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept
  icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
  udp sport 67 udp dport 68 accept
  udp sport 547 udp dport 546 accept
  iifname { "virbr*", "zv*" } udp dport { 53, 67 } accept
  iifname { "virbr*", "zv*" } tcp dport 53 accept
%s }
`, p.Default, strings.Join(parts, ", "), in.String())
	}
	if p.Output {
		verdict := p.OutputDefault
		if verdict == "" {
			verdict = "accept"
		}
		// Conntrack may first be loaded by this very transaction. An
		// existing SSH or Web request then has no prior flow entry. Allow
		// ACK-bearing replies from the exact protected listeners, including
		// the response that confirms this trial. New outbound SYNs are
		// still subject to the user's output policy.
		fmt.Fprintf(&table, ` chain output {
  type filter hook output priority filter; policy %s;
  oifname "lo" accept
  tcp sport { %s } tcp flags & ack == ack accept
  ct state established,related accept
  icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept
  icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
  udp sport 68 udp dport 67 accept
  udp sport 546 udp dport 547 accept
  oifname { "virbr*", "zv*" } udp sport 67 udp dport 68 accept
%s }
`, verdict, strings.Join(parts, ", "), out.String())
	}
	table.WriteString("}\n")
	return table.String(), nil
}

func (m *Machine) firewallHits(ctx context.Context) (map[int]FirewallCounter, error) {
	raw, err := m.r.run(ctx, 5*time.Second, nil, nft, "-j", "list", "table", "inet", fwTable)
	if err != nil {
		return nil, err
	}
	var data struct {
		NFTables []struct {
			Rule *struct {
				Comment string
				Expr    []json.RawMessage
			}
		}
	}
	if e := json.Unmarshal(raw, &data); e != nil {
		return nil, e
	}
	hits := map[int]FirewallCounter{}
	for _, item := range data.NFTables {
		if item.Rule == nil {
			continue
		}
		v, ok := strings.CutPrefix(item.Rule.Comment, "zslm-rule-")
		if !ok {
			continue
		}
		idx, e := strconv.Atoi(v)
		if e != nil || idx < 1 || idx > 128 {
			continue
		}
		for _, entry := range item.Rule.Expr {
			var row struct{ Counter *FirewallCounter }
			if json.Unmarshal(entry, &row) == nil && row.Counter != nil {
				hits[idx-1] = *row.Counter
				break
			}
		}
	}
	return hits, nil
}
