// Package loginguard holds the NAS Web sign-in policy. No network provider
// is required, and neither passwords nor challenge responses are persisted.
package loginguard

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

var (
	ErrDenied  = errors.New("登录来源不在允许范围内")
	ErrBlocked = errors.New("该地址已临时封禁，请稍后再试或联系管理员")
	ErrCaptcha = errors.New("图形验证未通过或已过期，请完成新题")
	ErrBusy    = errors.New("图形验证请求过于频繁，请稍后再试")
	ErrPolicy  = errors.New("登录防护配置无法读取，请在本机核对 login-guard.json")
)

type Policy struct {
	Captcha   bool     `json:"captcha"`
	Kinds     []string `json:"kinds"`
	Auto      bool     `json:"auto"`
	Failures  int      `json:"failures"`
	Window    int      `json:"windowMinutes"`
	Duration  int      `json:"blockMinutes"`
	AllowOnly bool     `json:"allowOnly"`
	Allow     []string `json:"allow"`
	Deny      []string `json:"deny"`
}

func Default() Policy {
	return Policy{Kinds: []string{"slider", "click", "recognize", "math"}, Auto: true, Failures: 8, Window: 10, Duration: 30, Allow: []string{}, Deny: []string{}}
}

type rules struct {
	Policy
	white, black []netip.Prefix
}

func prefixes(list []string) ([]string, []netip.Prefix, error) {
	if len(list) > 128 {
		return nil, nil, errors.New("每份地址清单最多 128 项")
	}
	var nets []netip.Prefix
	normalized := []string{}
	for _, raw := range list {
		v := strings.TrimSpace(raw)
		p, err := netip.ParsePrefix(v)
		literal := false
		if err != nil {
			ip, e := netip.ParseAddr(v)
			if e != nil || ip.Zone() != "" {
				return nil, nil, errors.New("请输入 IPv4、IPv6 或 CIDR 网段")
			}
			ip = ip.Unmap()
			p = netip.PrefixFrom(ip, ip.BitLen())
			literal = true
		}
		if p.Addr().Is4In6() || p != p.Masked() || p.Bits() == 0 {
			return nil, nil, fmt.Errorf("%s 不是可用的网络地址，请写明网段起点并避免全网规则", v)
		}
		if slices.Contains(nets, p) {
			continue
		}
		nets = append(nets, p)
		if literal || p.Bits() == p.Addr().BitLen() {
			normalized = append(normalized, p.Addr().String())
		} else {
			normalized = append(normalized, p.String())
		}
	}
	return normalized, nets, nil
}
func compile(p Policy) (rules, error) {
	var r rules
	if p.Failures < 2 || p.Failures > 30 || p.Window < 1 || p.Window > 1440 || p.Duration < 1 || p.Duration > 10080 {
		return r, errors.New("失败次数应为 2 至 30，统计窗口为 1 至 1440 分钟，封禁为 1 至 10080 分钟")
	}
	if len(p.Kinds) > 4 || p.Captcha && len(p.Kinds) == 0 {
		return r, errors.New("启用图形验证时至少选择一种题型")
	}
	for i, k := range p.Kinds {
		if !slices.Contains(Default().Kinds, k) || slices.Contains(p.Kinds[:i], k) {
			return r, errors.New("图形验证类型无效或重复")
		}
	}
	p.Kinds = slices.Clone(p.Kinds)
	var err error
	if p.Allow, r.white, err = prefixes(p.Allow); err != nil {
		return r, err
	}
	if p.Deny, r.black, err = prefixes(p.Deny); err != nil {
		return r, err
	}
	if p.AllowOnly && len(r.white) == 0 {
		return r, errors.New("仅白名单登录需要至少一个地址")
	}
	r.Policy = p
	return r, nil
}
func matches(a netip.Addr, list []netip.Prefix) bool {
	for _, n := range list {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// The caller supplies the socket peer or a source authenticated by the
// relay protocol. Never use client-supplied HTTP forwarding headers.
func address(src string) netip.Addr {
	ip, err := netip.ParseAddr(strings.TrimPrefix(src, "relay/"))
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}
	}
	return ip.Unmap()
}
func (r rules) access(src string) (bool, error) {
	a := address(src)
	white := matches(a, r.white)
	if !a.IsValid() || matches(a, r.black) || r.AllowOnly && !white {
		return false, ErrDenied
	}
	return white, nil
}

type Block struct {
	Source string    `json:"source"`
	Until  time.Time `json:"until"`
}
type State struct {
	Policy   Policy  `json:"policy"`
	Blocks   []Block `json:"blocks"`
	Current  string  `json:"current"`
	Revision uint64  `json:"revision"`
	Warning  string  `json:"warning,omitempty"`
}
type record struct {
	Policy   Policy `json:"policy"`
	Revision uint64 `json:"revision"`
}
type Guard struct {
	mu         sync.Mutex
	file, bans string
	config     rules
	revision   uint64
	broken     bool
	warning    string
	failures   map[string][]time.Time
	blocked    map[string]time.Time
	pending    map[string]question
	render     chan struct{}
	now        func() time.Time
}

const maxSources = 4096

func Open(dir string) *Guard {
	g := &Guard{file: filepath.Join(dir, "login-guard.json"), bans: filepath.Join(dir, "login-bans.json"),
		failures: make(map[string][]time.Time), blocked: make(map[string]time.Time), pending: make(map[string]question), render: make(chan struct{}, 3), now: time.Now}
	rec := record{Default(), 1}
	if err := secure.LoadBounded(g.file, &rec, 1<<20); err != nil && !errors.Is(err, os.ErrNotExist) {
		g.broken = true
	}
	r, err := compile(rec.Policy)
	if err != nil || rec.Revision == 0 {
		g.broken = true
	}
	if g.broken {
		log.Print(ErrPolicy)
		r, _ = compile(Default())
	}
	g.config = r
	g.revision = rec.Revision
	var bans map[string]time.Time
	if err := secure.LoadBounded(g.bans, &bans, 4<<20); err != nil && !errors.Is(err, os.ErrNotExist) || len(bans) > maxSources {
		g.warning = "无法读取临时封禁记录，请检查系统盘。固定访问规则仍然生效。"
	} else {
		now := g.now()
		for src, t := range bans {
			if t.After(now) && address(src).IsValid() {
				g.blocked[src] = t
			}
		}
	}
	return g
}
func (g *Guard) snapshot(src string) State {
	p := g.config.Policy
	p.Kinds = slices.Clone(p.Kinds)
	p.Allow = slices.Clone(p.Allow)
	p.Deny = slices.Clone(p.Deny)
	s := State{Policy: p, Current: src, Revision: g.revision, Blocks: []Block{}, Warning: g.warning}
	now := g.now()
	for key, t := range g.blocked {
		if now.Before(t) {
			s.Blocks = append(s.Blocks, Block{key, t})
		} else {
			delete(g.blocked, key)
		}
	}
	slices.SortFunc(s.Blocks, func(a, b Block) int { return a.Until.Compare(b.Until) })
	return s
}
func (g *Guard) State(src string) State { g.mu.Lock(); defer g.mu.Unlock(); return g.snapshot(src) }
func (g *Guard) Configure(src string, p Policy, revision uint64) (State, error) {
	r, err := compile(p)
	if err != nil {
		return State{}, err
	}
	if _, err = r.access(src); err != nil {
		return State{}, errors.New("这条规则会阻止你再次登录，请保留当前地址或相应网段")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if revision != g.revision {
		return State{}, errors.New("防护规则已更新，请刷新后再修改")
	}
	if err := secure.Save(g.file, record{r.Policy, revision + 1}); err != nil {
		return State{}, err
	}
	g.config = r
	g.revision++
	g.broken = false
	clear(g.pending)
	clear(g.failures)
	// A new allow rule or disabling bans takes effect immediately.
	for name := range g.blocked {
		if !p.Auto || matches(address(name), r.white) {
			delete(g.blocked, name)
		}
	}
	g.persist()
	return g.snapshot(src), nil
}
func (g *Guard) persist() {
	if err := secure.Save(g.bans, g.blocked); err != nil {
		g.warning = "无法保存临时封禁记录，重启后请重新核对。"
		log.Print(g.warning)
	} else {
		g.warning = ""
	}
}
func (g *Guard) Unblock(src, target string) (State, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.blocked[target]; !ok {
		return State{}, os.ErrNotExist
	}
	next := maps.Clone(g.blocked)
	delete(next, target)
	if err := secure.Save(g.bans, next); err != nil {
		return State{}, err
	}
	g.blocked = next
	g.warning = ""
	delete(g.failures, target)
	return g.snapshot(src), nil
}
func (g *Guard) Captcha() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.config.Captcha }
func (g *Guard) check(src string, automatic bool) error {
	if g.broken {
		return ErrPolicy
	}
	exempt, err := g.config.access(src)
	if err != nil {
		return err
	}
	if automatic && g.config.Auto && !exempt && g.now().Before(g.blocked[src]) {
		return ErrBlocked
	}
	return nil
}
func (g *Guard) Check(src string, automatic bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.check(src, automatic)
}

func (g *Guard) Success(src string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.failures, src)
}
func (g *Guard) Failure(src string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken || !g.config.Auto {
		return false
	}
	white, err := g.config.access(src)
	now := g.now()
	if white || err != nil || now.Before(g.blocked[src]) {
		return false
	}
	cutoff := now.Add(-time.Duration(g.config.Window) * time.Minute)
	if len(g.failures) >= maxSources || len(g.blocked) >= maxSources {
		for k, q := range g.failures {
			if len(q) == 0 || !q[len(q)-1].After(cutoff) {
				delete(g.failures, k)
			}
		}
		for k, end := range g.blocked {
			if !end.After(now) {
				delete(g.blocked, k)
			}
		}
	}
	q := g.failures[src]
	if len(q) == 0 && len(g.failures) >= maxSources {
		return false
	}
	for len(q) > 0 && !q[0].After(cutoff) {
		q = q[1:]
	}
	q = append(q, now)
	if len(q) < g.config.Failures {
		g.failures[src] = q
		return false
	}
	if len(g.blocked) >= maxSources {
		return false
	}
	delete(g.failures, src)
	g.blocked[src] = now.Add(time.Duration(g.config.Duration) * time.Minute)
	g.persist()
	return true
}
