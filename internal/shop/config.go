package shop

import (
	"context"
	"os"
	"path/filepath"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func (m *Manager) configPath(b Build) string { return filepath.Join(m.config, b.Manifest.ID, b.Data) }
func (m *Manager) loadConfig(b Build, id string) ([]byte, error) {
	if !secure.Hex(id, 16) {
		return nil, ErrChanged
	}
	v, e := ordinary(filepath.Join(m.configPath(b), id), b.Manifest.Resources.ConfigKiB*1024, 0600)
	if os.IsNotExist(e) {
		return nil, nil
	}
	return v, e
}
func (m *Manager) storeConfig(b Build, id string, v []byte) error {
	if !secure.Hex(id, 16) || len(v) > b.Manifest.Resources.ConfigKiB*1024 {
		return ErrLimit
	}
	dir := m.configPath(b)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e := room(dir, int64(len(v))+65536); e != nil {
		return e
	}
	file := filepath.Join(dir, id)
	if _, e := os.Lstat(file); os.IsNotExist(e) {
		list, err := os.ReadDir(dir)
		if err != nil || len(list) >= MaxInstances {
			return ErrLimit
		}
	}
	return secure.Replace(file, v)
}

// Copy only bounded instance records. Rollback switches the selected binary
// and its data generation in one registry write, never a half-migrated state.
func (m *Manager) copyConfig(src, dst Build) error {
	names, e := os.ReadDir(m.configPath(src))
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || len(names) > MaxInstances {
		return ErrState
	}
	for _, ent := range names {
		if !secure.Hex(ent.Name(), 16) {
			return ErrState
		}
		value, e := m.loadConfig(src, ent.Name())
		if e != nil {
			return e
		}
		if e = m.storeConfig(dst, ent.Name(), value); e != nil {
			_ = os.RemoveAll(m.configPath(dst))
			return e
		}
	}
	return nil
}
func (m *Manager) event(ctx context.Context, s registry, c Command) (Result, error) {
	index := s.index(c.ID)
	if index < 0 || s.Apps[index].Digest != c.Digest || !secure.Hex(c.Instance, 16) {
		return Result{}, ErrChanged
	}
	item := s.Apps[index]
	b := item.Build
	config, e := m.loadConfig(b, c.Instance)
	if e != nil {
		return Result{}, e
	}
	result := Result{Revision: gnapp.Hash(config), Used: len(config)}
	if c.Op == "backup" {
		result.Config = config
		return result, nil
	}
	if !m.status(s).Trusted(b.Manifest, b.Digest) || item.Retained {
		return Result{}, ErrOffline
	}
	if c.Op == "restore" {
		if !c.Accept || m.active(item) || c.Revision != result.Revision {
			return Result{}, ErrChanged
		}
		return result, m.storeConfig(b, c.Instance, c.Config)
	}
	if !m.active(item) {
		return Result{}, ErrOffline
	}
	if c.Op == "save" {
		if c.Revision != result.Revision {
			return Result{}, ErrChanged
		}
		return result, m.storeConfig(b, c.Instance, c.Config)
	}
	if c.Op != "run" || c.Request == nil || c.Request.Action == "health" || len(c.Request.Config) != 0 || c.Revision != "" && c.Revision != result.Revision {
		return Result{}, ErrChanged
	}
	r := *c.Request
	r.Config = config
	mf := b.Manifest
	if len(r.Files) > 0 && !mf.Allows("list") || r.Selected != "" && !mf.Allows("read") || r.Action == "tick" && !mf.Allows("background") {
		return Result{}, os.ErrPermission
	}
	pg, e := m.invoke(ctx, b, r)
	if e != nil {
		return Result{}, e
	}
	if pg.Write != nil && !mf.Allows(pg.Write.Operation) || pg.Notify && !mf.Allows("notify") || pg.Network != nil && r.Result != nil {
		return Result{}, os.ErrPermission
	}
	result.Page = &pg
	return result, nil
}
