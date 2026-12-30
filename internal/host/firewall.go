package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const nft = "/usr/sbin/nft"
const fwTable = "zslm_nas_input"
const fwOwner = "managed-by-zslm-nas/v1/"

type FirewallRule struct {
	Action   string `json:"action"`
	Source   string `json:"source,omitempty"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port,omitempty"`
	End      int    `json:"end,omitempty"`
}
type FirewallPolicy struct {
	Enabled bool           `json:"enabled"`
	Default string         `json:"default"`
	Rules   []FirewallRule `json:"rules"`
}
type FirewallStatus struct {
	FirewallPolicy
	Available bool   `json:"available"`
	Protected []int  `json:"protected"`
	Token     string `json:"token"`
	Active    bool   `json:"active"`
	Warning   string `json:"warning,omitempty"`
}

type fwState struct {
	mu         sync.Mutex
	listener   int
	trial      int
	until      time.Time
	generation uint64
}

func revisionOf(v any) string {
	b, _ := json.Marshal(v)
	return secure.Digest(string(b))
}

func cleanPrefix(value string) (netip.Prefix, error) {
	if ip, e := netip.ParseAddr(value); e == nil && !ip.Is4In6() && ip.Zone() == "" {
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	p, e := netip.ParsePrefix(value)
	if e != nil || p.Addr().Is4In6() || p.Masked() != p {
		return netip.Prefix{}, errors.New("来源必须为 IPv4、IPv6 地址或规范的 CIDR 网段")
	}
	return p, nil
}
func (r FirewallRule) expression() (string, error) {
	if r.Action != "accept" && r.Action != "drop" {
		return "", errors.New("规则动作只能是放行或丢弃")
	}
	if r.Protocol != "any" && r.Protocol != "tcp" && r.Protocol != "udp" {
		return "", errors.New("只支持 TCP、UDP 或所有协议")
	}
	if r.Port < 0 || r.Port > 65535 || r.End < 0 || r.End > 65535 || r.End != 0 && r.End < r.Port || r.Port == 0 && r.End != 0 || r.Protocol == "any" && r.Port != 0 {
		return "", errors.New("端口须在 1–65535 范围内，指定端口时请选择 TCP 或 UDP")
	}
	var expr string
	if r.Source != "" {
		p, e := cleanPrefix(r.Source)
		if e != nil {
			return "", e
		}
		if p.Addr().Is4() {
			expr = "ip saddr "
		} else {
			expr = "ip6 saddr "
		}
		expr += p.String() + " "
	} else if r.Port == 0 {
		return "", errors.New("需要指定来源或端口，全部流量请使用默认动作")
	}
	if r.Port > 0 {
		expr += r.Protocol + " dport " + strconv.Itoa(r.Port)
		if r.End > r.Port {
			expr += "-" + strconv.Itoa(r.End)
		}
		expr += " "
	} else if r.Protocol != "any" {
		expr += "meta l4proto " + r.Protocol + " "
	}
	return expr + r.Action, nil
}

func (p FirewallPolicy) batch(protected []int) (string, error) {
	if (p.Default != "accept" && p.Default != "drop") || len(p.Rules) > 128 {
		return "", errors.New("检查防火墙默认动作与规则数量，最多 128 条")
	}
	seen := map[string]bool{}
	var lines strings.Builder
	for i, r := range p.Rules {
		expr, err := r.expression()
		if err != nil {
			return "", fmt.Errorf("第 %d 条规则：%w", i+1, err)
		}
		key := strings.TrimSuffix(expr, r.Action)
		if seen[key] {
			return "", fmt.Errorf("第 %d 条与此前规则匹配条件重复", i+1)
		}
		seen[key] = true
		lines.WriteString("  " + expr + "\n")
	}
	const clear = "destroy table inet " + fwTable + "\n"
	if !p.Enabled {
		return clear, nil
	}
	ports := []int{22, 80, 443}
	for _, port := range protected {
		if port != 443 && (port < 1024 || port > 65535 || port == 2022) {
			return "", errors.New("无效的网页端口")
		}
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	// Own exactly one input hook. Never flush the ruleset, change forward
	// policy, rewrite a pre-existing table or take over libvirt's NAT.
	return clear + fmt.Sprintf(`table inet %s {
 comment "%s%s"
 chain input {
  type filter hook input priority filter; policy %s;
  iifname "lo" accept
  tcp dport { %s } accept
  ct state established,related accept
  meta l4proto { icmp, ipv6-icmp } accept
  udp sport 67 udp dport 68 accept
  udp sport 547 udp dport 546 accept
  iifname { "virbr*", "zv*" } udp dport { 53, 67 } accept
  iifname { "virbr*", "zv*" } tcp dport 53 accept
%s }
}
`, fwTable, fwOwner, revisionOf(p), p.Default, strings.Join(parts, ", "), lines.String()), nil
}
func (m *Machine) firewallFile() string { return filepath.Join(m.db, "firewall.json") }
func (m *Machine) policy() (FirewallPolicy, error) {
	p := FirewallPolicy{Default: "drop"}
	err := secure.LoadBounded(m.firewallFile(), &p, 128<<10)
	if errors.Is(err, os.ErrNotExist) {
		return FirewallPolicy{Default: "drop"}, nil
	}
	if err != nil {
		return p, err
	}
	_, err = p.batch(nil)
	return p, err
}

// Protect the *bound* HTTPS port, not the saved preference. A failed
// bind can mean that another service now owns the saved port. The live
// record is scoped to the Web unit and removed when that unit stops.
func validListener(port int) bool {
	return port == 443 || port >= 1024 && port <= 65535 && port != 2022
}

func (m *Machine) managementPorts() []int {
	st := &m.fw
	list := []int{443}
	if validListener(st.listener) && st.listener != 443 {
		list = append(list, st.listener)
	}
	if st.trial > 0 && time.Now().Before(st.until) && !slices.Contains(list, st.trial) {
		list = append(list, st.trial)
	}
	return list
}

func (m *Machine) ownedTable(ctx context.Context) (string, error) {
	b, err := m.r.run(ctx, 5*time.Second, nil, nft, "list", "tables", "inet")
	if err != nil {
		return "", err
	}
	if !slices.Contains(strings.Split(string(b), "\n"), "table inet "+fwTable) {
		return "", nil
	}
	b, err = m.r.run(ctx, 5*time.Second, nil, nft, "list", "table", "inet", fwTable)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if stamp, ok := strings.CutPrefix(line, `comment "`+fwOwner); ok && strings.HasSuffix(stamp, `"`) {
			id := strings.TrimSuffix(stamp, `"`)
			if hashPattern.MatchString(id) {
				return id, nil
			}
		}
		if strings.HasPrefix(line, "chain ") {
			break
		}
	}
	return "", errors.New("已有同名非受管 nftables 表，未改动")
}
func (m *Machine) applyFirewall(ctx context.Context, p FirewallPolicy) error {
	batch, err := p.batch(m.managementPorts())
	if err != nil {
		return err
	}
	if !p.Enabled && !available(nft) {
		return nil
	}
	id, err := m.ownedTable(ctx)
	if err != nil {
		return err
	}
	if !p.Enabled && id == "" {
		return nil
	}
	if _, err = m.r.run(ctx, 8*time.Second, strings.NewReader(batch), nft, "-c", "-f", "-"); err != nil {
		return fmt.Errorf("防火墙预检失败：%w", err)
	}
	if _, err = m.r.run(ctx, 8*time.Second, bytes.NewBufferString(batch), nft, "-f", "-"); err != nil {
		return fmt.Errorf("应用防火墙失败：%w", err)
	}
	return nil
}
func (m *Machine) firewallStatus(ctx context.Context, p FirewallPolicy) FirewallStatus {
	s := FirewallStatus{FirewallPolicy: p, Available: available(nft), Token: revisionOf(p), Protected: []int{22, 80, 443}}
	s.Protected = append(s.Protected, m.managementPorts()[1:]...)
	if !s.Available {
		s.Warning = "请先安装 Debian nftables"
		return s
	}
	id, err := m.ownedTable(ctx)
	s.Active = id != ""
	if err != nil {
		s.Warning = err.Error()
	} else if s.Active != p.Enabled || s.Active && s.Token != id {
		s.Warning = "已保存策略与内核表状态不同，请核对后重新应用"
	}
	return s
}
func (m *Machine) firewall(ctx context.Context, r Request) (Reply, error) {
	m.fw.mu.Lock()
	defer m.fw.mu.Unlock()
	p, err := m.policy()
	if err != nil {
		return Reply{}, fmt.Errorf("防火墙配置不可读：%w", err)
	}
	switch r.Action {
	case "save":
		if r.Firewall == nil || r.Token != revisionOf(p) {
			return Reply{}, errors.New("策略已有变化，请重新读取")
		}
		next := *r.Firewall
		if _, err = next.batch(nil); err != nil {
			return Reply{}, err
		}
		if err = m.applyFirewall(ctx, next); err != nil {
			return Reply{}, err
		}
		if err = secure.Save(m.firewallFile(), next); err != nil {
			if current, e := m.policy(); e == nil && revisionOf(current) == revisionOf(next) {
				return Reply{}, err
			}
			return Reply{}, errors.Join(err, m.applyFirewall(context.Background(), p))
		}
		p = next
	case "":
	case "listener":
		// Only the local Web process can announce a port. Re-read its runtime
		// record to reject out-of-order or stale startup notifications.
		info, ok := readConsole(LiveConsole)
		if !ok || !validListener(r.Listener) || r.Listener != info.Port {
			return Reply{}, os.ErrInvalid
		}
		m.fw.listener = r.Listener
		if p.Enabled {
			return Reply{}, m.applyFirewall(ctx, p)
		}
		return Reply{}, nil
	case "sync":
		if !validListener(r.Listener) {
			return Reply{}, os.ErrInvalid
		}
		m.fw.listener = r.Listener
		return Reply{}, m.refreshEntrance(ctx, p, r.Slot)
	default:
		return Reply{}, os.ErrInvalid
	}
	status := m.firewallStatus(ctx, p)
	return Reply{Firewall: &status}, nil
}
func (m *Machine) refreshEntrance(ctx context.Context, p FirewallPolicy, trial int) error {
	if trial != 0 && !validListener(trial) {
		return os.ErrInvalid
	}
	if trial != 0 {
		m.vmMu.RLock()
		err := m.eachVM(func(v VM) error {
			for _, r := range v.Forwards {
				if r.Listen == trial {
					return fmt.Errorf("虚拟机 %s 已预留该端口", v.Name)
				}
			}
			return nil
		})
		m.vmMu.RUnlock()
		if err != nil {
			return err
		}
	}
	st := &m.fw
	st.generation++
	timer := st.generation
	st.trial = trial
	st.until = time.Now().Add(2 * time.Minute)
	if trial != 0 {
		time.AfterFunc(2*time.Minute+time.Second, func() {
			st.mu.Lock()
			defer st.mu.Unlock()
			if timer != st.generation {
				return
			}
			st.trial = 0
			if current, e := m.policy(); e == nil && current.Enabled {
				if err := m.applyFirewall(context.Background(), current); err != nil {
					log.Printf("防火墙撤销试用端口失败：%v", err)
				}
			}
		})
	}
	if p.Enabled {
		return m.applyFirewall(ctx, p)
	}
	return nil
}
func (m *Machine) restoreFirewall(ctx context.Context) {
	m.fw.mu.Lock()
	defer m.fw.mu.Unlock()
	if info, ok := readConsole(LiveConsole); ok && validListener(info.Port) {
		m.fw.listener = info.Port
	}
	p, err := m.policy()
	if err == nil && p.Enabled {
		err = m.applyFirewall(ctx, p)
	}
	if err != nil {
		log.Printf("防火墙恢复失败：%v", err)
	}
}
