package shop

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Location is selected by the privileged agent. The zero value is unassigned.
// A pool name on its own is never sufficient to reopen data.
type Location struct {
	Pool         string `json:"pool,omitempty"`
	Registration string `json:"registration,omitempty"`
}

var poolID = regexp.MustCompile("^[a-z][a-z0-9_]{0,14}$")

func (l Location) Valid() bool {
	return poolID.MatchString(l.Pool) && l.Pool != "local" && secure.Hex(l.Registration, 32)
}

// Placement is internal to the agent. No command accepts a filesystem path.
type Placement interface {
	DefaultLocation(string) (Location, error)
	ConfigBase(Location, string, bool) (string, error)
}

func (m *Manager) target(s registry, id string) (Location, error) {
	if n := s.index(id); n >= 0 {
		return s.Apps[n].Location, nil
	}
	if m.placement == nil {
		return Location{}, ErrOffline
	}
	loc, err := m.placement.DefaultLocation(id)
	if err != nil {
		return Location{}, err
	}
	if !loc.Valid() {
		return Location{}, ErrState
	}
	return loc, nil
}

func (m *Manager) configPath(b Build, create bool) (string, error) {
	if !secure.Hex(b.Data, 16) || !b.Location.Valid() || !b.Manifest.Valid() {
		return "", ErrState
	}
	if m.placement == nil {
		return "", ErrOffline
	}
	base, e := m.placement.ConfigBase(b.Location, b.Manifest.ID, create)
	if e != nil {
		return "", e
	}
	path := filepath.Join(base, b.Data)
	if create {
		if err := os.Mkdir(path, 0700); err != nil {
			return "", err
		}
	}
	info, e := os.Lstat(path)
	if e != nil {
		if os.IsNotExist(e) {
			return "", errors.New("应用数据目录缺失，已停止访问。请核对存储池和备份")
		}
		return "", e
	}
	parent, err := os.Lstat(base)
	if err != nil || !parent.IsDir() || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Dev != parent.Sys().(*syscall.Stat_t).Dev {
		return "", ErrState
	}
	return path, nil
}

// Remove only the exact generation in the agent registry, never all files
// named after the app on an imported disk.
func (m *Manager) dropConfig(b Build) error {
	dir, e := m.configPath(b, false)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	return os.RemoveAll(dir)
}

// PoolUser reports a blocker while the agent holds its data placement lock.
// A temporary detach only blocks active apps. Retirement must also protect
// stopped instances and the private state retained after uninstall.
func (m *Manager) PoolUser(pool string, retire bool) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, e := m.read()
	if e != nil {
		return "", e
	}
	for _, b := range s.Apps {
		if b.Location.Pool == pool && (retire || m.active(b)) {
			return b.Manifest.ID, nil
		}
	}
	return "", nil
}

// Locations includes stopped apps and retained data. A missing program
// or revoked key does not authorize destruction of its configuration.
func (m *Manager) Locations() (map[string]Location, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, e := m.read()
	if e != nil {
		return nil, e
	}
	out := make(map[string]Location, len(s.Apps))
	for _, app := range s.Apps {
		out[app.Manifest.ID] = app.Location
	}
	return out, nil
}
