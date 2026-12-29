package market

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// The executable, manifest cache, per-user configuration and ephemeral
// service trees always stay on the system disk. Only personal app state moves.
const AppRoot = "/var/lib/zslm-nas-agent/apps"

// Retained identifies data left on a pool after uninstall. The inactive
// publisher need not be trusted again to repatriate it.
type Retained struct {
	ID       string   `json:"id"`
	Location Location `json:"location"`
}

type Location struct {
	Volume     string `json:"volume,omitempty"`
	Folder     string `json:"folder,omitempty"`
	Generation string `json:"generation,omitempty"`
}

func (l Location) valid() bool {
	return (l.Volume == "" || model.Name(l.Volume) && l.Volume != "local" && len(l.Volume) <= 15) &&
		(l.Folder == "" || model.Name(l.Folder)) && (l.Generation == "" || secure.Hex(l.Generation, 12))
}
func (m *Manager) WithVolumes(open func(string) (*os.File, error)) *Manager {
	m.openVolume = open
	return m
}
func (m *Manager) UsesVolume(name string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, err := m.read()
	if err != nil {
		return false, err
	}
	for _, l := range s.Locations {
		if l.Volume == name {
			return true, nil
		}
	}
	return false, nil
}

type pinned struct{ *os.File }

func (p pinned) path(file string) string {
	return filepath.Join(fmt.Sprintf("/proc/self/fd/%d", p.Fd()), file)
}
func openDir(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
}

// Each component is checked relative to a pinned parent descriptor. Never
// follow a symlink, cross filesystems or enter a user-writable directory.
func child(base *os.File, name string, create bool) (*os.File, error) {
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return nil, errPolicy
	}
	parent, e := base.Stat()
	if e != nil {
		return nil, e
	}
	path := pinned{base}.path(name)
	if create {
		if e = os.Mkdir(path, 0700); e != nil {
			if !os.IsExist(e) {
				return nil, e
			}
		} else if e = base.Sync(); e != nil {
			return nil, e
		}
	}
	sub, e := openDir(path)
	if e != nil {
		return nil, e
	}
	info, e := sub.Stat()
	if e != nil || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Dev != parent.Sys().(*syscall.Stat_t).Dev {
		sub.Close()
		return nil, errPolicy
	}
	return sub, nil
}
func (m *Manager) dirFor(id string, loc Location, config, create bool) (pinned, error) {
	if !gnapp.ID.MatchString(id) || !loc.valid() {
		return pinned{}, errPolicy
	}
	var base *os.File
	var err error
	var parts []string
	if config || loc.Volume == "" {
		base, err = openDir(m.dir)
		if err != nil {
			return pinned{}, err
		}
		st, e := base.Stat()
		if e != nil || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			base.Close()
			return pinned{}, errPolicy
		}
		if config {
			parts = []string{"config", id}
		} else {
			parts = []string{"data"}
		}
	} else {
		if m.openVolume == nil {
			return pinned{}, errPolicy
		}
		base, err = m.openVolume(loc.Volume)
		if err != nil {
			return pinned{}, err
		}
		parts = []string{"app-data"}
	}
	if !config {
		parts = append(parts, id)
		folder, generation := loc.Folder, loc.Generation
		if folder == "" {
			folder = "default"
		}
		if generation == "" {
			generation = "initial"
		}
		parts = append(parts, folder, generation)
	}
	for _, part := range parts {
		next, e := child(base, part, create)
		base.Close()
		if e != nil {
			return pinned{}, e
		}
		base = next
	}
	return pinned{base}, nil
}
func (p pinned) stat(key string) (os.FileInfo, error) {
	if !hashOK(key) {
		return nil, errPolicy
	}
	st, e := os.Lstat(p.path(key))
	if e != nil {
		return nil, e
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	parent, err := p.Stat()
	if err != nil || !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || sys.Nlink != 1 || sys.Uid != uint32(os.Geteuid()) || sys.Dev != parent.Sys().(*syscall.Stat_t).Dev || st.Size() > gnapp.MaxState {
		return nil, errPolicy
	}
	return st, nil
}
func (p pinned) load(key string) ([]byte, error) {
	if _, e := p.stat(key); e != nil {
		if os.IsNotExist(e) {
			return nil, nil
		}
		return nil, e
	}
	return os.ReadFile(p.path(key))
}
func (p pinned) space(b []byte) error {
	if len(b) > gnapp.MaxState {
		return errLimit
	}
	var fs syscall.Statfs_t
	if e := syscall.Fstatfs(int(p.Fd()), &fs); e != nil {
		return e
	}
	if fs.Bavail*uint64(fs.Bsize) < uint64(len(b))+(1<<30) {
		return errors.New("应用存储需保留 1 GiB 空间")
	}
	return nil
}
func (p pinned) save(key string, b []byte) error {
	if _, err := p.stat(key); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := p.space(b); err != nil {
		return err
	}
	return secure.Replace(p.path(key), b)
}

// Stage records only in a fresh destination, under the manager's exclusive
// lock. A transfer error or cancellation must not leave a usable partial
// copy. After a registry write has been attempted, its commit may be
// ambiguous (e.g. fsync error), so neither side may be discarded on error.
func stageRecords(ctx context.Context, src, dst pinned, names []string) (err error) {
	if files, e := dst.Readdirnames(1); len(files) != 0 || e != io.EOF {
		return errPolicy
	}
	var staged []string
	defer func() {
		if err == nil || len(staged) == 0 {
			return
		}
		var failed bool
		for _, key := range staged {
			if _, e := dst.stat(key); e != nil || os.Remove(dst.path(key)) != nil {
				failed = true
			}
		}
		if dst.Sync() != nil || failed {
			err = errors.Join(err, errors.New("请核对迁移目标中遗留的应用数据"))
		}
	}()
	for _, key := range names {
		if err = ctx.Err(); err != nil {
			return err
		}
		if _, e := src.stat(key); e != nil {
			return e
		}
		body, e := src.load(key)
		if e != nil {
			return e
		}
		if err = dst.space(body); err != nil {
			return err
		}
		if err = secure.CreateOnce(dst.path(key), body); err != nil {
			return err
		}
		staged = append(staged, key)
		readback, e := dst.load(key)
		if e != nil || gnapp.Hash(readback) != gnapp.Hash(body) {
			return errDigest
		}
	}
	if err = dst.Sync(); err != nil {
		return err
	}
	return ctx.Err()
}

// Copy to a fresh generation and verify every record before committing the
// registry. A failed copy never redirects writes or erases the source.
func (m *Manager) move(ctx context.Context, s registry, r Request) (Reply, error) {
	old := s.Locations[r.ID]
	loc := r.Location
	app, installed := s.Installed[r.ID]
	if r.Action == "return-data" {
		// Valid only for the exact inactive location listed to the admin.
		// Its sole destination is a fresh generation on the system disk.
		if installed || !gnapp.ID.MatchString(r.ID) || r.Digest != "" || old.Volume == "" || !secure.Hex(old.Generation, 12) || loc != (Location{Generation: old.Generation}) {
			return Reply{}, errDigest
		}
	} else if !installed || app.Digest != r.Digest || app.Enabled || !loc.valid() || loc.Generation != old.Generation {
		return Reply{}, errors.New("请停用应用，刷新后再迁移数据")
	}
	if loc.Volume == old.Volume && loc.Folder == old.Folder {
		return m.list(s), nil
	}
	if err := m.stop(ctx, r.ID); err != nil {
		return Reply{}, err
	}
	src, e := m.dirFor(r.ID, old, false, old.Generation == "")
	if e != nil {
		return Reply{}, e
	}
	defer src.Close()
	loc.Generation = secure.Random(12)
	dst, e := m.dirFor(r.ID, loc, false, true)
	if e != nil {
		return Reply{}, e
	}
	defer dst.Close()
	names, e := src.Readdirnames(513)
	if e != nil && e != io.EOF || len(names) > 512 {
		return Reply{}, errPolicy
	}
	if err := stageRecords(ctx, src, dst, names); err != nil {
		return Reply{}, err
	}
	if s.Locations == nil {
		s.Locations = map[string]Location{}
	}
	s.Locations[r.ID] = loc
	if e = m.save(s); e != nil {
		return Reply{}, e
	}
	// The switch is committed. Only the verified source records from this
	// exact app folder may be removed. A cleanup failure leaves a safe copy.
	for _, key := range names {
		if e = os.Remove(src.path(key)); e != nil {
			return Reply{}, errors.New("迁移已完成，请核对原目录中剩余的私有数据")
		}
	}
	if e = src.Sync(); e != nil {
		return Reply{}, e
	}
	return m.list(s), nil
}

func (m *Manager) materialize(p Package) error {
	body, e := m.program(p)
	if e != nil {
		return e
	}
	if m.demo {
		return nil
	}
	base, e := openDir(m.path("programs"))
	if e != nil {
		return e
	}
	defer base.Close()
	parent, e := child(base, p.ID, true)
	if e != nil {
		return e
	}
	defer parent.Close()
	path := pinned{parent}.path(p.Digest)
	if _, e = os.Lstat(path); e == nil {
		_, e = m.installedCode(p)
		return e
	} else if !os.IsNotExist(e) {
		return e
	}
	if e = m.room(len(body)); e != nil {
		return e
	}
	if e = secure.Replace(path, body); e != nil {
		return e
	}
	return os.Chmod(path, 0555)
}
func (m *Manager) installedCode(p Package) (string, error) {
	if !gnapp.ID.MatchString(p.ID) || !hashOK(p.Digest) {
		return "", errPolicy
	}
	dir := m.path("programs", p.ID)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return "", errPolicy
	}
	path := filepath.Join(dir, p.Digest)
	st, err = os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0555 || st.Size() != p.Bytes || st.Size() > gnapp.MaxProgram {
		return "", errPolicy
	}
	b, err := os.ReadFile(path)
	if err != nil || gnapp.Hash(b) != p.SHA256 {
		return "", errPolicy
	}
	return path, nil
}
