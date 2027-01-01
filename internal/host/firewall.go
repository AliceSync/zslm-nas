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
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/ports"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const LiveBindings = "/run/zslm-nas-plugins/listeners.json"
const nft = "/usr/sbin/nft"
const fwTable = "zslm_nas_input"
const fwOwner = "managed-by-zslm-nas/v1/"

type fwState struct {
	mu         sync.Mutex
	ports      ports.Bindings
	generation uint64
	trial      *firewallTrial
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
		return netip.Prefix{}, errors.New("地址必须为 IPv4、IPv6 地址或规范的 CIDR 网段")
	}
	return p, nil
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

// Reserve SSH, the recovery HTTPS endpoint and only those additional
// listeners the Web service actually bound (including the active trial).
func (m *Machine) managementPorts() []int {
	b := m.fw.ports.Active(time.Now())
	if b.HTTPS == 0 {
		b.HTTP = 80
	}
	list := []int{22, 443}
	for _, v := range []int{b.HTTP, b.HTTPS, b.TrialHTTPS, b.TrialHTTP} {
		if v > 0 && !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	slices.Sort(list)
	return list
}

func liveBindings() (ports.Bindings, error) {
	var b ports.Bindings
	err := secure.LoadBounded(LiveBindings, &b, 1024)
	if err == nil && !b.Valid(time.Now()) {
		err = os.ErrInvalid
	}
	return b.Active(time.Now()), err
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

type firewallTrial struct {
	FirewallTrial
	policy FirewallPolicy
	timer  *time.Timer
}

func (m *Machine) effectiveFirewall(saved FirewallPolicy) FirewallPolicy {
	if t := m.fw.trial; t != nil {
		return t.policy
	}
	return saved
}
func (m *Machine) finishTrial() {
	if m.fw.trial != nil {
		if m.fw.trial.timer != nil {
			m.fw.trial.timer.Stop()
		}
		m.fw.trial = nil
	}
}

// The candidate never replaces the persisted configuration before keep.
// Agent restarts reapply the last confirmed policy, including disabled.
func (m *Machine) rollbackFirewall(id string) {
	m.fw.mu.Lock()
	defer m.fw.mu.Unlock()
	t := m.fw.trial
	if t == nil || t.ID != id {
		return
	}
	if err := m.applyFirewall(context.Background(), t.Previous); err != nil {
		log.Printf("防火墙试用回退失败，稍后重试，%v", err)
		t.timer = time.AfterFunc(10*time.Second, func() { m.rollbackFirewall(id) })
		return
	}
	log.Print("防火墙试用超时，已还原")
	m.finishTrial()
}
func (m *Machine) startTrial(previous, next FirewallPolicy) {
	t := &firewallTrial{FirewallTrial: FirewallTrial{ID: secure.Random(16), Until: time.Now().Add(120 * time.Second), Previous: previous}, policy: next}
	m.fw.trial = t
	t.timer = time.AfterFunc(time.Until(t.Until), func() { m.rollbackFirewall(t.ID) })
}

func (m *Machine) firewallStatus(ctx context.Context, p FirewallPolicy) FirewallStatus {
	s := FirewallStatus{FirewallPolicy: p, Available: available(nft), Token: revisionOf(p), Protected: m.managementPorts()}
	if t := m.fw.trial; t != nil {
		view := t.FirewallTrial
		s.Trial = &view
	}
	if !s.Available {
		s.Warning = "请先安装 Debian nftables"
		return s
	}
	id, err := m.ownedTable(ctx)
	s.Active = id != ""
	if err != nil {
		s.Warning = err.Error()
	} else if s.Active != p.Enabled || s.Active && s.Token != id {
		s.Warning = "当前策略与内核表状态不同，请核对后重新应用"
	} else if s.Active {
		s.Hits, err = m.firewallHits(ctx)
		if err != nil {
			s.Warning = "读取规则计数失败"
		}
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
	saved := p
	p = m.effectiveFirewall(p)
	t := m.fw.trial
	switch r.Action {
	case "save":
		if t != nil {
			return Reply{}, errors.New("请先保留或还原当前试用策略")
		}
		if r.Firewall == nil || r.Token != revisionOf(p) {
			return Reply{}, errors.New("策略已有变化，请重新读取")
		}
		next := *r.Firewall
		if _, err = next.batch(nil); err != nil {
			return Reply{}, err
		}
		if err = m.applyFirewall(ctx, next); err != nil {
			// A timeout can race a successful kernel commit. Reconcile even
			// if the HTTP request has already been cancelled.
			if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
				err = errors.Join(err, m.applyFirewall(context.Background(), p))
			}
			return Reply{}, err
		}
		if next.Enabled || p.Enabled {
			m.startTrial(p, next)
		} else if err = secure.Save(m.firewallFile(), next); err != nil {
			return Reply{}, err
		}
		p = next
	case "keep", "restore":
		if t == nil || r.Token != t.ID {
			return Reply{}, errors.New("试用已结束，请重新读取")
		}
		if r.Action == "restore" {
			if err = m.applyFirewall(ctx, saved); err != nil {
				return Reply{}, err
			}
			p = saved
		} else {
			if !time.Now().Before(t.Until) || revisionOf(saved) != revisionOf(t.Previous) {
				return Reply{}, errors.New("试用已过期或配置已变化")
			}
			id, e := m.ownedTable(ctx)
			if e != nil {
				return Reply{}, e
			}
			if p.Enabled && id != revisionOf(p) || !p.Enabled && id != "" {
				return Reply{}, errors.New("内核策略已变化，不可保留")
			}
			if err = secure.Save(m.firewallFile(), p); err != nil {
				if current, e := m.policy(); e == nil && revisionOf(current) == revisionOf(p) {
					m.finishTrial()
				}
				return Reply{}, err
			}
		}
		m.finishTrial()
	case "recover":
		if err = m.applyFirewall(ctx, saved); err != nil {
			return Reply{}, err
		}
		m.finishTrial()
		p = saved
	case "":
	case "sync":
		b, e := liveBindings()
		if e != nil {
			return Reply{}, e
		}
		if b.TrialHTTPS != 0 {
			if !m.vmMu.TryRLock() {
				return Reply{}, errors.New("虚拟机配置变更中，请稍后试用端口")
			}
			err = m.eachVM(func(v VM) error {
				for _, f := range v.Forwards {
					if f.Listen == b.TrialHTTPS || f.Listen == b.TrialHTTP {
						return fmt.Errorf("虚拟机 %s 已预留端口 %d", v.Name, f.Listen)
					}
				}
				return nil
			})
			m.vmMu.RUnlock()
			if err != nil {
				return Reply{}, err
			}
		}
		return Reply{}, m.refreshEntrance(ctx, p, b)
	default:
		return Reply{}, os.ErrInvalid
	}
	status := m.firewallStatus(ctx, p)
	return Reply{Firewall: &status}, nil
}
func (m *Machine) refreshEntrance(ctx context.Context, p FirewallPolicy, b ports.Bindings) error {
	st := &m.fw
	st.generation++
	timer := st.generation
	st.ports = b
	if b.TrialHTTPS != 0 {
		time.AfterFunc(time.Until(time.UnixMilli(b.Until))+time.Second, func() {
			st.mu.Lock()
			defer st.mu.Unlock()
			if st.generation != timer {
				return
			}
			st.ports = st.ports.Active(time.Now())
			if current, e := m.policy(); e == nil && m.effectiveFirewall(current).Enabled {
				current = m.effectiveFirewall(current)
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
	b, e := liveBindings()
	if e != nil {
		b = ports.Bindings{HTTPS: 443, HTTP: 80}
		if info, ok := readConsole(LiveConsole); ok && (ports.Bindings{HTTPS: info.Port}).Valid(time.Now()) {
			b.HTTPS = info.Port
		}
	}
	p, err := m.policy()
	if err == nil {
		err = m.refreshEntrance(ctx, p, b)
		if err == nil && !p.Enabled {
			err = m.applyFirewall(ctx, p)
		}
	}
	if err != nil {
		log.Printf("防火墙恢复失败：%v", err)
	}
}
