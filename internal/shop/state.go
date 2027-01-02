package shop

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/AliceSync/zslm-nas/gnapp"
	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Manager struct {
	placement  Placement
	base, boot string
	mu         sync.RWMutex
	jobs       chan struct{}
	run        func(context.Context, string, Build, app.Request) (app.Page, error)
	now        func() time.Time
	stage      *pending
}

func WithPlacement(dir string, provider Placement) *Manager {
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	m := &Manager{placement: provider, base: filepath.Join(dir, "apps"), boot: strings.TrimSpace(string(boot)), jobs: make(chan struct{}, 4), run: isolated, now: func() time.Time { return time.Now().UTC() }}
	return m
}

type bound struct {
	Package
	Boot       string `json:"boot"`
	Highest    string `json:"highest"`
	LastDigest string `json:"lastDigest"`
}
type checkpoint struct {
	Serial uint64 `json:"serial"`
	Hash   string `json:"hash"`
}
type registry struct {
	Revision    uint64                `json:"revision"`
	Keys        []Key                 `json:"keys,omitempty"`
	Denied      []string              `json:"denied,omitempty"`
	Blocked     []string              `json:"blocked,omitempty"`
	Source      Source                `json:"source"`
	Checkpoints map[string]checkpoint `json:"checkpoints,omitempty"`
	Catalog     []byte                `json:"catalog,omitempty"`
	Cached      time.Time             `json:"cached,omitzero"`
	Apps        []bound               `json:"apps,omitempty"`
}
type pending struct {
	review       Review
	owner, token string
}

func (s registry) index(id string) int {
	return slices.IndexFunc(s.Apps, func(v bound) bool { return v.Manifest.ID == id })
}
func (m *Manager) file() string { return filepath.Join(m.base, "registry.json") }
func (s registry) token() string {
	data, _ := json.Marshal(s)
	return gnapp.Hash(data)
}
func keyValid(k Key) bool {
	if gnapp.Fingerprint(k.Public) == "" || k.Name == "" || strings.TrimSpace(k.Name) != k.Name || len(k.Name) > 96 || strings.ContainsFunc(k.Name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return false
	}
	return k.Role == "publisher" || k.Role == "catalog"
}
func (s registry) catalogTrusted(k string) bool {
	return slices.ContainsFunc(s.Keys, func(a Key) bool { return a.Role == "catalog" && a.Public == k }) && !slices.Contains(s.Denied, gnapp.Fingerprint(k))
}
func (s registry) valid() bool {
	if len(s.Apps) > MaxApps || len(s.Keys) > 128 || len(s.Denied)+len(s.Blocked) > 4096 || len(s.Checkpoints) > 128 {
		return false
	}
	keys := map[string]bool{}
	for _, k := range s.Keys {
		if !keyValid(k) || keys[k.Public] {
			return false
		}
		keys[k.Public] = true
	}
	for _, x := range [][]string{s.Denied, s.Blocked} {
		for _, d := range x {
			if !secure.Hex(d, 32) {
				return false
			}
		}
	}
	valid := func(b Build) bool {
		return b.Location.Valid() && b.Manifest.Valid() && secure.Hex(b.Digest, 32) && secure.Hex(b.Data, 16)
	}
	for i, b := range s.Apps {
		if s.index(b.Manifest.ID) != i || !app.Release.MatchString(b.Highest) || !secure.Hex(b.LastDigest, 32) || !valid(b.Build) || b.Previous != nil && (!valid(*b.Previous) || b.Previous.Location != b.Location || b.Previous.Manifest.ID != b.Manifest.ID || b.Previous.Manifest.Key != b.Manifest.Key || b.Previous.Data == b.Data) {
			return false
		}
	}
	if s.Source != (Source{}) && (!s.Source.Valid() || !s.catalogTrusted(s.Source.Key)) {
		return false
	}
	if len(s.Catalog) > 0 {
		c, e := app.VerifyCatalog(s.Catalog, s.Source.Key, s.Cached)
		if e != nil || s.Checkpoints[gnapp.Fingerprint(s.Source.Key)] != (checkpoint{c.Serial, gnapp.Hash(s.Catalog)}) {
			return false
		}
	}
	return true
}
func (m *Manager) read() (registry, error) {
	var s registry
	e := secure.LoadBounded(m.file(), &s, 4<<20)
	if os.IsNotExist(e) {
		return registry{}, nil
	}
	if e != nil || !s.valid() {
		return registry{}, ErrState
	}
	return s, nil
}
func (m *Manager) save(s *registry) error {
	s.Revision++
	if !s.valid() {
		return ErrState
	}
	return secure.Save(m.file(), s)
}
func (m *Manager) active(b bound) bool {
	if b.Retained {
		return false
	}
	if m.boot == "" {
		return false
	}
	if b.Boot == m.boot {
		return b.Active
	}
	return b.Auto
}
func (m *Manager) status(s registry) Status {
	o := Status{Token: s.token(), Keys: s.Keys, RevokedKeys: s.Denied, RevokedPackages: s.Blocked, Source: s.Source, Cached: s.Cached}
	if len(s.Catalog) > 0 {
		c, e := app.VerifyCatalog(s.Catalog, s.Source.Key, s.Cached)
		if e == nil {
			o.Catalog = &c
			o.Expired = c.Expires <= m.now().Unix() || c.Issued > m.now().Unix()+300
		}
	}
	for _, b := range s.Apps {
		p := b.Package
		p.Active = m.active(b)
		if _, err := m.configPath(b.Build, false); err != nil {
			p.Active = false
			p.Warning = "应用数据池不可用或配置目录异常，已暂停访问"
		}
		if !o.Trusted(p.Manifest, p.Digest) {
			p.Active = false
			p.Auto = false
			p.Warning = "签名信任已失效，禁止运行"
		}
		if !p.Retained {
			if st, e := os.Lstat(filepath.Join(m.jail(b.Build), "app")); e != nil || !st.Mode().IsRegular() || st.Size() != p.Manifest.Bytes {
				p.Warning = "程序缺失或损坏，请重新安装签名包"
				p.Active = false
			}
		}
		o.Packages = append(o.Packages, p)
	}
	return o
}
func addUnique(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}
func (s *registry) revoke(key string) {
	s.Denied = addUnique(s.Denied, key)
	if s.Source.Key != "" && gnapp.Fingerprint(s.Source.Key) == key {
		s.Source = Source{}
		s.Catalog = nil
		s.Cached = time.Time{}
	}
	for i, v := range s.Apps {
		if gnapp.Fingerprint(v.Manifest.Key) == key {
			s.Apps[i].Active = false
			s.Apps[i].Auto = false
		}
	}
}
func (m *Manager) sources(s *registry, c Command, in io.Reader) error {
	switch c.Op {
	case "trust":
		if !keyValid(c.Key) || slices.ContainsFunc(s.Keys, func(k Key) bool { return k.Public == c.Key.Public }) || slices.Contains(s.Denied, gnapp.Fingerprint(c.Key.Public)) {
			return ErrTrust
		}
		s.Keys = append(s.Keys, c.Key)
	case "revoke":
		if !slices.ContainsFunc(s.Keys, func(k Key) bool { return gnapp.Fingerprint(k.Public) == c.Digest }) {
			return ErrTrust
		}
		s.revoke(c.Digest)
	case "source":
		if c.Source != (Source{}) && (!c.Source.Valid() || !s.catalogTrusted(c.Source.Key)) {
			return errors.New("请填写可信 HTTPS 目录文件地址并选择目录签名公钥")
		}
		s.Source = c.Source
		s.Catalog = nil
		s.Cached = time.Time{}
	case "sync":
		if in == nil || !s.Source.Valid() || !s.catalogTrusted(s.Source.Key) {
			return ErrTrust
		}
		b, e := io.ReadAll(io.LimitReader(in, app.MaxCatalog+1))
		if e != nil {
			return e
		}
		now := m.now()
		cat, e := app.VerifyCatalog(b, s.Source.Key, now)
		if e != nil {
			return e
		}
		fp := gnapp.Fingerprint(s.Source.Key)
		prev := s.Checkpoints[fp]
		hash := gnapp.Hash(b)
		if prev.Serial > cat.Serial || prev.Serial == cat.Serial && prev.Hash != hash {
			return errors.New("拒绝旧版目录或同序号不同内容")
		}
		if s.Checkpoints == nil {
			s.Checkpoints = map[string]checkpoint{}
		}
		s.Checkpoints[fp] = checkpoint{cat.Serial, hash}
		for _, x := range cat.RevokedKeys {
			if x == fp {
				return ErrTrust
			}
			if slices.ContainsFunc(s.Keys, func(k Key) bool { return k.Role == "catalog" && gnapp.Fingerprint(k.Public) == x }) {
				return ErrTrust
			}
			s.revoke(x)
		}
		for _, d := range cat.RevokedPackages {
			s.Blocked = addUnique(s.Blocked, d)
			for i, v := range s.Apps {
				if v.Digest == d {
					s.Apps[i].Active = false
					s.Apps[i].Auto = false
				}
			}
		}
		s.Catalog = b
		s.Cached = now
	default:
		return ErrChanged
	}
	return m.save(s)
}

func (m *Manager) Do(ctx context.Context, c Command, in io.Reader) (Result, error) {
	if c.Op == "run" {
		select {
		case m.jobs <- struct{}{}:
			defer func() { <-m.jobs }()
		default:
			return Result{}, errors.New("应用执行繁忙，请稍后重试")
		}
	}
	readOnly := c.Op == "status" || c.Op == "run" || c.Op == "backup"
	if readOnly {
		m.mu.RLock()
		defer m.mu.RUnlock()
	} else {
		if !m.mu.TryLock() {
			return Result{}, errors.New("应用请求正在处理，请稍后重试")
		}
		defer m.mu.Unlock()
		// Reviews are session-bound and cannot survive a service restart.
		if m.stage == nil || !m.stage.review.Expires.After(m.now()) {
			m.stage = nil
			_ = os.Remove(m.stageFile())
		}
		if e := os.MkdirAll(m.base, 0700); e != nil {
			return Result{}, e
		}
	}
	s, e := m.read()
	if e != nil {
		return Result{}, e
	}
	if c.Op != "status" && (c.Owner == "" || !secure.Same(s.token(), c.Token)) {
		return Result{}, ErrChanged
	}
	if c.Op != "preview" && c.Op != "sync" && in != nil {
		return Result{}, ErrChanged
	}
	switch c.Op {
	case "status":
	case "run", "backup", "save", "restore":
		return m.event(ctx, s, c)
	case "trust", "revoke", "source", "sync":
		e = m.sources(&s, c, in)
	case "preview":
		return m.preview(s, c, in)
	case "install":
		e = m.approve(ctx, &s, c)
	case "start", "stop", "auto", "rollback", "uninstall", "purge":
		e = m.lifecycle(ctx, &s, c)
	default:
		return Result{}, os.ErrPermission
	}
	if e != nil {
		return Result{}, e
	}
	st := m.status(s)
	return Result{Status: &st}, nil
}
