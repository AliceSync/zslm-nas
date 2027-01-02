package shop

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/version"
)

func (m *Manager) stageFile() string { return filepath.Join(m.base, "candidate.gnapp") }
func (m *Manager) preview(s registry, c Command, in io.Reader) (Result, error) {
	if in == nil {
		return Result{}, app.ErrPackage
	}
	raw, e := app.Read(in)
	if e != nil {
		return Result{}, e
	}
	mf, _, e := app.Verify(raw)
	if e != nil {
		return Result{}, e
	}
	sum := gnapp.Hash(raw)
	st := m.status(s)
	if !st.Trusted(mf, sum) {
		return Result{}, ErrTrust
	}
	if app.VersionCompare(mf.Minimum, version.Number) > 0 {
		return Result{}, errors.New("应用要求更高版本的作死Nas")
	}
	if c.Digest != "" {
		offer, e := st.Available(c.Digest)
		if e != nil || !offer.Matches(mf, raw) {
			return Result{}, app.ErrCatalog
		}
	}
	loc, e := m.target(s, mf.ID)
	if e != nil {
		return Result{}, e
	}
	approval := Review{Build: Build{Manifest: mf, Digest: sum, Location: loc}, Approval: secure.Random(24), Expires: m.now().Add(10 * time.Minute), Candidate: strings.Contains(mf.Version, "-rc."), Online: c.Digest != ""}
	var old app.Manifest
	if n := s.index(mf.ID); n >= 0 {
		v := s.Apps[n]
		old = v.Manifest
		if old.Key != mf.Key || old.Publisher != mf.Publisher {
			return Result{}, ErrTrust
		}
		if old.Schema != mf.Schema {
			return Result{}, errors.New("数据格式不相容，禁止自动迁移。请先备份配置")
		}
		cmp := app.VersionCompare(mf.Version, v.Highest)
		if cmp < 0 || cmp == 0 && sum != v.LastDigest {
			return Result{}, errors.New("拒绝降级或用同版本号替换已签发内容，请使用保留的回退版本")
		}
		approval.PreviousVersion = old.Version
	} else if len(s.Apps) >= MaxApps {
		return Result{}, ErrLimit
	}
	for _, p := range mf.Permissions {
		if !old.Allows(p.Name) {
			approval.Added = append(approval.Added, p.Name)
		}
	}
	allocation, e := appliance.LockAllocation(filepath.Dir(m.base))
	if e != nil {
		return Result{}, e
	}
	defer allocation.Close()
	if e = room(m.base, int64(len(raw))*2+(4<<20)); e != nil {
		return Result{}, e
	}
	if e = secure.Replace(m.stageFile(), raw); e != nil {
		return Result{}, e
	}
	m.stage = &pending{approval, c.Owner, c.Token}
	return Result{Review: &approval}, nil
}
func (m *Manager) approve(ctx context.Context, s *registry, c Command) error {
	pending := m.stage
	if pending == nil || !secure.Same(pending.owner, c.Owner) || !secure.Same(pending.token, c.Token) || !secure.Same(pending.review.Approval, c.Approval) || !pending.review.Expires.After(m.now()) {
		return ErrChanged
	}
	r := pending.review
	if !c.Accept || r.Candidate && !c.Candidate || c.Digest != r.Digest || c.ID != r.Manifest.ID {
		return errors.New("需要核对权限变更、版本及候选版风险")
	}
	raw, e := ordinary(m.stageFile(), app.MaxBundle, 0600)
	if e != nil || gnapp.Hash(raw) != r.Digest {
		return ErrChanged
	}
	st := m.status(*s)
	if !st.Trusted(r.Manifest, r.Digest) {
		return ErrTrust
	}
	if r.Online {
		offer, err := st.Available(r.Digest)
		if err != nil || !offer.Matches(r.Manifest, raw) {
			return app.ErrCatalog
		}
	}
	m.stage = nil
	defer os.Remove(m.stageFile())
	item := r.Build
	loc, e := m.target(*s, c.ID)
	if e != nil {
		return e
	}
	if loc != item.Location {
		return ErrChanged
	}
	item.Installed = m.now()
	item.Data = secure.Random(16)
	next := bound{Package: Package{Build: item}, Boot: m.boot, Highest: item.Manifest.Version, LastDigest: item.Digest}
	var drop *Build
	index := s.index(c.ID)
	// Only roll back files unique to this candidate. A failed repair or a
	// reinstall after rollback may share the program with an existing slot.
	keepProgram, committed, madeConfig := false, false, false
	defer func() {
		if committed {
			return
		}
		if !keepProgram {
			_ = os.RemoveAll(m.version(item))
		}
		if madeConfig {
			_ = m.dropConfig(item)
		}
	}()
	if index >= 0 {
		v := s.Apps[index]
		keepProgram = v.Digest == item.Digest || v.Previous != nil && v.Previous.Digest == item.Digest
		if _, e = m.configPath(v.Build, false); e != nil {
			return e
		}
		next.Auto = v.Auto
		next.Active = m.active(v)
		switch {
		case v.Digest == r.Digest:
			next.Data = v.Data
			next.Previous = v.Previous
		case v.Retained:
			next.Data = v.Data
		default:
			prev := v.Build
			next.Previous = &prev
			drop = v.Previous
		}
	}
	if next.Data == item.Data {
		if _, e = m.configPath(item, true); e != nil {
			return e
		}
		madeConfig = true
		if index >= 0 {
			if e = m.copyConfig(s.Apps[index].Build, item); e != nil {
				return e
			}
		}
	}
	// The previous root and its state snapshot remain intact until a verified
	// replacement passes health and the complete registry has been fsynced.
	if m.verify(item) != nil {
		// An existing damaged or interrupted staging directory is never executed.
		dir := m.version(item)
		if _, e = os.Lstat(dir); e == nil {
			if e = os.RemoveAll(dir); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		if e = m.isolate(item, raw); e != nil {
			return e
		}
	}
	if e = m.check(ctx, item); e != nil {
		return e
	}
	if index < 0 {
		s.Apps = append(s.Apps, next)
	} else {
		s.Apps[index] = next
	}
	// After publication an fsync error can mean the new registry is
	// visible but not durable. Preserve both generations in that case.
	if !s.valid() {
		return ErrState
	}
	committed = true
	if e = m.save(s); e != nil {
		return e
	}
	if drop != nil {
		if drop.Digest != next.Digest {
			_ = os.RemoveAll(m.version(*drop))
		}
		if drop.Data != next.Data {
			_ = m.dropConfig(*drop)
		}
	}
	return nil
}
func (m *Manager) lifecycle(ctx context.Context, s *registry, c Command) error {
	i := s.index(c.ID)
	if i < 0 || c.Digest != s.Apps[i].Digest {
		return ErrChanged
	}
	b := &s.Apps[i]
	if b.Retained && c.Op != "purge" {
		return ErrOffline
	}
	if c.Op != "stop" && !(c.Op == "auto" && !c.Auto) {
		if _, err := m.configPath(b.Build, false); err != nil {
			return err
		}
	}
	trusted := func(v Build) bool {
		_, err := m.configPath(v, false)
		return err == nil && m.status(*s).Trusted(v.Manifest, v.Digest)
	}
	switch c.Op {
	case "auto":
		if c.Auto && !trusted(b.Build) {
			return ErrTrust
		}
		if c.Auto {
			if err := m.check(ctx, b.Build); err != nil {
				return err
			}
		}
		b.Active = m.active(*b)
		b.Boot = m.boot
		b.Auto = c.Auto
	case "start":
		if !trusted(b.Build) {
			return ErrTrust
		}
		if err := m.check(ctx, b.Build); err != nil {
			return err
		}
		b.Active = true
		b.Boot = m.boot
	case "stop":
		b.Active = false
		b.Boot = m.boot
	case "rollback":
		if b.Previous == nil || !c.Accept {
			return ErrChanged
		}
		if !trusted(*b.Previous) {
			return ErrTrust
		}
		if strings.Contains(b.Previous.Manifest.Version, "-rc.") && !c.Candidate {
			return ErrTrust
		}
		if err := m.check(ctx, *b.Previous); err != nil {
			return err
		}
		current := b.Build
		b.Build = *b.Previous
		b.Previous = &current
	case "uninstall":
		b.Active = false
		b.Auto = false
		b.Boot = m.boot
		b.Retained = true
		prev := b.Previous
		b.Previous = nil
		if err := m.save(s); err != nil {
			return err
		}
		if err := os.RemoveAll(filepath.Join(m.base, c.ID, "versions")); err != nil {
			return err
		}
		if prev != nil {
			return m.dropConfig(*prev)
		}
		return nil
	case "purge":
		if !b.Retained || !c.Accept {
			return errors.New("请先卸载应用，再确认清除私有配置")
		}
		if err := m.dropConfig(b.Build); err != nil {
			return err
		}
		if err := os.RemoveAll(filepath.Join(m.base, c.ID)); err != nil {
			return err
		}
		s.Apps = slices.Delete(s.Apps, i, i+1)
	default:
		return ErrChanged
	}
	return m.save(s)
}
