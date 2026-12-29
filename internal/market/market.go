// Package market is the local, offline catalogue. Only the privileged agent
// writes the catalogue and programme store. Bundles never supply pathnames.
package market

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/appsvc"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const maxCatalog = 48
const maxKeys = 32
const maxRecords = 256

type Package struct {
	gnapp.Manifest
	Digest  string `json:"digest"`
	Builtin bool   `json:"builtin"`
}
type Listing struct {
	Location Location `json:"location"`
	Package
	Installed *Package `json:"installed,omitempty"`
	Enabled   bool     `json:"enabled"`
	Update    bool     `json:"update"`
	Suspended bool     `json:"suspended,omitempty"`
}
type Request struct {
	Location   Location       `json:"location"`
	Private    string         `json:"private,omitempty"`
	User       string         `json:"user,omitempty"`
	Action     string         `json:"action"`
	ID         string         `json:"id,omitempty"`
	Key        string         `json:"key,omitempty"`
	Digest     string         `json:"digest,omitempty"`
	Confirm    string         `json:"confirm,omitempty"`
	Generation string         `json:"generation,omitempty"`
	Call       *gnapp.Request `json:"call,omitempty"`
}
type Reply struct {
	Retained  []Retained  `json:"retained,omitempty"`
	Suspended []string    `json:"suspended,omitempty"`
	Personal  []Personal  `json:"personal,omitempty"`
	Data      []byte      `json:"data,omitempty"`
	Apps      []Listing   `json:"apps,omitempty"`
	Keys      []string    `json:"keys,omitempty"`
	Page      *gnapp.Page `json:"page,omitempty"`
}
type installed struct {
	Package
	Enabled bool `json:"enabled"`
}
type release struct {
	Key     string `json:"key"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}
type registry struct {
	Locations map[string]Location  `json:"locations,omitempty"`
	Suspended []string             `json:"suspended,omitempty"`
	Keys      []string             `json:"keys"`
	Catalog   map[string]Package   `json:"catalog"`
	Installed map[string]installed `json:"installed"`
	History   map[string]release   `json:"history"`
}

func (s registry) admitted(p Package) bool {
	if !gnapp.ID.MatchString(p.ID) || !hashOK(p.Digest) {
		return false
	}
	if p.Builtin {
		return strings.HasPrefix(p.ID, "gn-") && p.Key == ""
	}
	return p.Validate() == nil && gnapp.Fingerprint(p.Key) != "" && slices.Contains(s.Keys, p.Key) && s.History[p.ID].Key == p.Key
}
func hashOK(d string) bool { return len(d) == 64 && strings.Trim(d, "0123456789abcdef") == "" }

var (
	errSuspended = errors.New("发行者已隔离，请先核实风险并在发行者页面处理")
	errPolicy    = errors.New("应用目录登记或文件不一致，请核对并从可信备份恢复")
	errDigest    = errors.New("内容已变化，请刷新应用详情后重新确认")
	errBlocked   = errors.New("应用尚未安装、未启用或版本已变更")
	errLimit     = errors.New("已达到本地商店容量限制")
)

type Manager struct {
	openVolume func(string) (*os.File, error)
	dir        string
	demo       bool
	mu         sync.RWMutex
	workers    sync.Mutex
	pool       map[string]*worker
	once       sync.Once
	builtin    []Package
	initErr    error
}

func New(dir string, demo bool) *Manager {
	return &Manager{dir: dir, demo: demo, pool: make(map[string]*worker)}
}
func (m *Manager) path(parts ...string) string { return filepath.Join(m.dir, filepath.Join(parts...)) }
func (m *Manager) init() error {
	m.once.Do(func() {
		for _, p := range []string{"", "objects", "work", "config", "programs", "data"} {
			name := m.path(p)
			if e := os.MkdirAll(name, 0700); e != nil {
				m.initErr = e
				return
			}
			if st, e := os.Lstat(name); e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
				m.initErr = errPolicy
				return
			}
		}
		// Any orphaned copies here were created by the previous agent.
		// PartOf=zslm-nas-agent.service stops its sandbox units on restart.
		dirs, e := os.ReadDir(m.path("work"))
		if e != nil {
			m.initErr = e
			return
		}
		for _, d := range dirs {
			if d.IsDir() && len(d.Name()) == 24 && strings.Trim(d.Name(), "0123456789abcdef") == "" {
				if e = os.RemoveAll(m.path("work", d.Name())); e != nil {
					m.initErr = e
					return
				}
			}
		}
		body := []byte("local-demo")
		if !m.demo {
			var e error
			body, e = os.ReadFile("/proc/self/exe")
			if e != nil || len(body) > gnapp.MaxProgram {
				m.initErr = errPolicy
				return
			}
		}
		hash := gnapp.Hash(body)
		for _, v := range appsvc.Catalog() {
			v.Platform = "linux-amd64"
			v.Bytes = int64(len(body))
			v.SHA256 = hash
			m.builtin = append(m.builtin, Package{Manifest: v, Digest: gnapp.Hash([]byte("builtin:" + v.ID + ":" + hash)), Builtin: true})
		}
	})
	if m.initErr != nil {
		return m.initErr
	}
	for _, part := range []string{"", "objects", "work", "config", "programs", "data"} {
		st, err := os.Lstat(m.path(part))
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errPolicy
		}
	}
	return nil
}
func (m *Manager) room(n int) error {
	var st syscall.Statfs_t
	if e := syscall.Statfs(m.dir, &st); e != nil {
		return e
	}
	if st.Bavail*uint64(st.Bsize) < uint64(n)+(1<<30) {
		return errors.New("系统盘剩余空间不足，应用操作需保留 1 GiB")
	}
	return nil
}
func (m *Manager) read() (registry, error) {
	var s registry
	if e := m.init(); e != nil {
		return s, e
	}
	e := secure.Load(m.path("registry.json"), &s)
	if errors.Is(e, os.ErrNotExist) {
		if _, flag := os.Lstat(m.path("initialized")); !errors.Is(flag, os.ErrNotExist) {
			return s, errPolicy
		}
		return registry{Keys: []string{}, Catalog: map[string]Package{}, Installed: map[string]installed{}, History: map[string]release{}}, nil
	}
	if e != nil || s.Catalog == nil || s.Installed == nil || s.History == nil || len(s.Catalog) > maxCatalog || len(s.Keys) > maxKeys || len(s.History) > maxRecords {
		return s, errPolicy
	}
	for id, loc := range s.Locations {
		if !gnapp.ID.MatchString(id) || !loc.valid() || !secure.Hex(loc.Generation, 12) {
			return s, errPolicy
		}
	}
	for i, k := range s.Keys {
		if gnapp.Fingerprint(k) == "" || slices.Contains(s.Keys[:i], k) {
			return s, errPolicy
		}
	}
	for i, k := range s.Suspended {
		if !slices.Contains(s.Keys, k) || slices.Contains(s.Suspended[:i], k) {
			return s, errPolicy
		}
	}
	for id, p := range s.Catalog {
		if id != p.ID || p.Builtin || !s.admitted(p) || s.History[id].Digest != p.Digest || s.History[id].Version != p.Version {
			return s, errPolicy
		}
	}
	for id, v := range s.Installed {
		if id != v.ID || !s.admitted(v.Package) || v.Enabled && s.suspended(v.Key) {
			return s, errPolicy
		}
	}
	return s, nil
}
func (m *Manager) save(s registry) error {
	if e := secure.Save(m.path("registry.json"), s); e != nil {
		return e
	}
	if e := secure.Replace(m.path("initialized"), []byte("v1\n")); e != nil {
		return e
	}
	// Delete only immutable objects no longer referenced by the committed registry.
	used := map[string]bool{}
	for _, p := range s.Catalog {
		used[p.Digest] = true
	}
	for _, v := range s.Installed {
		used[v.Digest] = true
	}
	if dirs, err := os.ReadDir(m.path("programs")); err == nil {
		for _, dir := range dirs {
			if !dir.IsDir() || !gnapp.ID.MatchString(dir.Name()) {
				continue
			}
			path := m.path("programs", dir.Name())
			if files, e := os.ReadDir(path); e == nil {
				for _, f := range files {
					if hashOK(f.Name()) && f.Type().IsRegular() && s.Installed[dir.Name()].Digest != f.Name() {
						_ = os.Remove(filepath.Join(path, f.Name()))
					}
				}
			}
		}
	}
	if files, e := os.ReadDir(m.path("objects")); e == nil {
		for _, f := range files {
			name := f.Name()
			if hashOK(name) && !used[name] && f.Type().IsRegular() {
				_ = os.Remove(m.path("objects", name))
			}
		}
	}
	return nil
}
func (m *Manager) catalog(s registry) map[string]Package {
	list := maps.Clone(s.Catalog)
	for _, b := range m.builtin {
		list[b.ID] = b
	}
	return list
}
func (m *Manager) list(s registry) Reply {
	out := Reply{Keys: s.Keys, Suspended: s.Suspended}
	for _, id := range slices.Sorted(maps.Keys(s.Locations)) {
		loc := s.Locations[id]
		if _, installed := s.Installed[id]; !installed && loc.Volume != "" {
			out.Retained = append(out.Retained, Retained{ID: id, Location: loc})
		}
	}
	list := m.catalog(s)
	for _, id := range slices.Sorted(maps.Keys(list)) {
		p := list[id]
		v := Listing{Package: p, Location: s.Locations[id], Suspended: s.suspended(p.Key)}
		if inst, ok := s.Installed[id]; ok {
			v.Installed = &inst.Package
			v.Enabled = inst.Enabled
			v.Update = inst.Digest != p.Digest
			if p.Builtin && v.Update {
				v.Enabled = false
			}
		}
		out.Apps = append(out.Apps, v)
	}
	return out
}
func (m *Manager) program(p Package) ([]byte, error) {
	var body []byte
	if p.Builtin {
		if m.demo {
			return []byte("local-demo"), nil
		}
		var e error
		body, e = os.ReadFile("/proc/self/exe")
		if e != nil || p.Digest != gnapp.Hash([]byte("builtin:"+p.ID+":"+gnapp.Hash(body))) {
			return nil, errDigest
		}
	} else {
		if !hashOK(p.Digest) {
			return nil, errPolicy
		}
		f, e := os.Open(m.path("objects", p.Digest))
		if e != nil {
			return nil, errPolicy
		}
		b, e := gnapp.Read(f)
		f.Close()
		if e != nil || gnapp.Hash(b) != p.Digest {
			return nil, errPolicy
		}
		manifest, code, e := gnapp.Verify(b)
		if e != nil || !reflect.DeepEqual(manifest, p.Manifest) {
			return nil, errPolicy
		}
		body = code
	}
	if gnapp.Hash(body) != p.SHA256 {
		return nil, errPolicy
	}
	if e := gnapp.Executable(body); e != nil {
		return nil, e
	}
	return body, nil
}
func (m *Manager) Import(r io.Reader, digest string) (Reply, error) {
	if !hashOK(digest) {
		return Reply{}, errDigest
	}
	b, e := gnapp.Read(r)
	if e != nil {
		return Reply{}, e
	}
	if gnapp.Hash(b) != digest {
		return Reply{}, errDigest
	}
	manifest, body, e := gnapp.Verify(b)
	if e != nil {
		return Reply{}, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, e := m.read()
	if e != nil {
		return Reply{}, e
	}
	if !slices.Contains(s.Keys, manifest.Key) {
		return Reply{}, errors.New("发行者尚未加入本机信任列表")
	}
	if s.suspended(manifest.Key) {
		return Reply{}, errSuspended
	}
	id := manifest.ID
	old, exists := s.History[id]
	if exists && (old.Key != manifest.Key || old.Digest != digest && !gnapp.Newer(manifest.Version, old.Version)) {
		return Reply{}, errors.New("拒绝更换发行者、降级或重复使用版本号")
	}
	if !exists && len(s.History) >= maxRecords {
		return Reply{}, errLimit
	}
	if _, ok := s.Catalog[id]; !ok && len(s.Catalog) >= maxCatalog {
		return Reply{}, errLimit
	}
	if e = gnapp.Executable(body); e != nil {
		return Reply{}, e
	}
	if e = m.room(len(b)); e != nil {
		return Reply{}, e
	}
	if e = secure.Replace(m.path("objects", digest), b); e != nil {
		return Reply{}, e
	}
	s.Catalog[id] = Package{Manifest: manifest, Digest: digest}
	s.History[id] = release{manifest.Key, manifest.Version, digest}
	if e = m.save(s); e != nil {
		return Reply{}, e
	}
	return m.list(s), nil
}
func (m *Manager) Do(ctx context.Context, r Request) (Reply, error) {
	if r.Action == "list" || r.Action == "call" {
		m.mu.RLock()
		defer m.mu.RUnlock()
		s, e := m.read()
		if e != nil {
			return Reply{}, e
		}
		if r.Action == "list" {
			return m.list(s), nil
		}
		return m.call(ctx, s, r)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, e := m.read()
	if e != nil {
		return Reply{}, e
	}
	switch r.Action {
	case "move-data", "return-data":
		return m.move(ctx, s, r)
	case "personal", "exportData", "clearData":
		return m.personal(ctx, s, r)
	case "suspend", "restore":
		return m.publisher(s, r)
	case "trust", "untrust":
		fp := gnapp.Fingerprint(r.Key)
		if fp == "" || r.Confirm != strings.ToUpper(r.Action)+" "+fp {
			return Reply{}, errors.New("请核对并输入完整的发行者公钥指纹")
		}
		if r.Action == "trust" {
			if s.suspended(r.Key) {
				return Reply{}, errSuspended
			}
			if !slices.Contains(s.Keys, r.Key) {
				if len(s.Keys) >= maxKeys {
					return Reply{}, errLimit
				}
				s.Keys = append(s.Keys, r.Key)
			}
		} else {
			for _, v := range s.Installed {
				if v.Key == r.Key {
					return Reply{}, errors.New("请先卸载该发行者的所有应用")
				}
			}
			s.Suspended = slices.DeleteFunc(s.Suspended, func(k string) bool { return k == r.Key })
			s.Keys = slices.DeleteFunc(s.Keys, func(k string) bool { return k == r.Key })
			maps.DeleteFunc(s.Catalog, func(_ string, p Package) bool { return p.Key == r.Key })
		}
	case "install", "forget", "uninstall", "start", "stop", "flush":
		p, ok := m.catalog(s)[r.ID]
		if !ok || !s.admitted(p) {
			return Reply{}, errPolicy
		}
		if s.suspended(p.Key) && (r.Action == "start" || r.Action == "install") {
			return Reply{}, errSuspended
		}
		prev, installedBefore := s.Installed[r.ID]
		switch r.Action {
		case "install":
			if r.Digest != p.Digest {
				return Reply{}, errDigest
			}
			if m.demo && !p.Builtin {
				return Reply{}, errors.New("演示环境只允许运行内置应用")
			}
			if e = m.materialize(p); e != nil {
				return Reply{}, e
			}
			if e = m.stop(ctx, p.ID); e != nil {
				return Reply{}, e
			}
			folder, err := m.dirFor(p.ID, Location{}, true, true)
			if err != nil {
				return Reply{}, err
			}
			folder.Close()
			s.Installed[p.ID] = installed{Package: p}
		case "forget":
			if installedBefore || p.Builtin || p.Digest != r.Digest || r.Confirm != "FORGET "+p.ID {
				return Reply{}, os.ErrPermission
			}
			delete(s.Catalog, p.ID)
		default:
			if !installedBefore || prev.Digest != r.Digest {
				return Reply{}, errDigest
			}
			if r.Action == "uninstall" && r.Confirm != "REMOVE "+p.ID {
				return Reply{}, fmt.Errorf("请输入 REMOVE %s", p.ID)
			}
			if e = m.stop(ctx, p.ID); e != nil {
				return Reply{}, e
			}
			switch r.Action {
			case "start":
				// Fail closed on a missing, altered or non-responsive executable.
				if !m.demo {
					if _, e = m.invoke(ctx, prev.Package, "check", Location{}, "none", gnapp.Request{App: p.ID, User: "check", Action: "ping"}, true); e != nil {
						return Reply{}, e
					}
				}
				prev.Enabled = true
				s.Installed[p.ID] = prev
			case "stop":
				prev.Enabled = false
				s.Installed[p.ID] = prev
			case "uninstall":
				delete(s.Installed, p.ID)
			case "flush":
				return Reply{}, nil
			}
		}
	default:
		return Reply{}, os.ErrPermission
	}
	if e = m.save(s); e != nil {
		return Reply{}, e
	}
	return m.list(s), nil
}
