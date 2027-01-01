package vault

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
)

type madeDir struct {
	root *os.File
	name string
}

// Registered checks whether the agent's inventory corresponds to the
// published policy. Simulated volumes have no agent-issued identity.
func (fs *FS) Registered(name, id string) bool {
	return fs.volumeIdentity == nil || id != "" && fs.store.Snapshot().PoolIDs[name] == id
}

type publishedPool struct{ name, id string }

// Discover only roots that passed the same descriptor verification as file I/O.
// No guessed paths, no fallback to system storage on a missing mount.
func (fs *FS) online() ([]publishedPool, error) {
	dirs, e := os.ReadDir(fs.base)
	if e != nil {
		return nil, e
	}
	var result []publishedPool
	for _, dir := range dirs {
		name := dir.Name()
		if !dir.IsDir() || !model.Name(name) {
			continue
		}
		var id string
		f, err := fs.openChecked("/"+name, true, &id)
		if err == nil {
			f.Close()
			result = append(result, publishedPool{name, id})
		}
	}
	return result, nil
}

// RefreshHomes is also used for the first publication of an asynchronously
// assembled array. Do not touch policy.json on an ordinary observation.
func (fs *FS) RefreshHomes() error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	d := fs.store.Snapshot()
	if len(d.Users) == 0 {
		return nil
	}
	pools, e := fs.online()
	if e != nil {
		return e
	}
	// Independent mounts can become writable at different times. A bad
	// import must never roll back assignments on another, healthy pool.
	var failed []error
	for _, pool := range pools {
		if users, ok := d.PoolUsers[pool.name]; !ok || d.PoolIDs[pool.name] != pool.id || len(users) < len(d.Users) {
			if err := fs.provision([]publishedPool{pool}, func(*model.State) error { return nil }, false); err != nil {
				failed = append(failed, fmt.Errorf("%s: %w", pool.name, err))
			}
		}
	}
	return errors.Join(failed...)
}
func (fs *FS) homePolicy(update func(*model.State) error) error {
	return fs.provision(nil, update, true)
}

var errUnchanged = errors.New("no home changes")

func (fs *FS) provision(pools []publishedPool, update func(*model.State) error, explicit bool) error {
	var created []madeDir
	var handles []*os.File
	defer func() {
		for _, f := range handles {
			f.Close()
		}
	}()
	err := fs.store.Update(func(d *model.State) error {
		prev := fs.store.Snapshot()
		if e := update(d); e != nil {
			return e
		}
		selected := d.HomePool != prev.HomePool
		if explicit && !selected && len(prev.Users) == len(d.Users) {
			return nil
		}
		if explicit {
			var e error
			pools, e = fs.online()
			if e != nil && !os.IsNotExist(e) {
				return e
			}
			if selected && !slices.ContainsFunc(pools, func(p publishedPool) bool { return p.name == d.HomePool }) {
				return errors.New("所选存储池未挂载")
			}
		}
		if d.PoolUsers == nil {
			d.PoolUsers = map[string][]string{}
		}
		var names []string
		for name := range d.Users {
			if !model.Name(name) {
				return os.ErrInvalid
			}
			names = append(names, name)
		}
		sort.Strings(names)
		changed := false
		ensure := func(dir *os.File, name string) (*os.File, error) {
			e := makeDir(dir, name)
			if e == nil {
				created = append(created, madeDir{dir, name})
			} else if !errors.Is(e, os.ErrExist) {
				return nil, e
			}
			f, e := directory(dir, name)
			if e != nil {
				return nil, e
			}
			handles = append(handles, f)
			return f, nil
		}
		for _, publication := range pools {
			pool := publication.name
			assigned, known := d.PoolUsers[pool]
			if known && d.PoolIDs[pool] != publication.id {
				if d.Referenced("/" + pool) {
					return fmt.Errorf("存储池 %s 的身份已改变，请先核对原有目录授权", pool)
				}
				// A host operation may have completed just before a power loss.
				// Neither old assignments nor dormant instance paths can be reused.
				forgetPool(d, pool)
				fs.quotas = nil
				fs.invalidate("/" + pool)
				assigned, known = nil, false
			}
			if known && len(assigned) == len(names) {
				continue
			}
			var id string
			root, err := fs.openChecked("/"+pool, true, &id)
			if err != nil {
				return err
			}
			handles = append(handles, root)
			if publication.id != id {
				return ErrChanged
			}
			if _, err = ensure(root, "system"); err != nil {
				return err
			}
			users, err := ensure(root, "user")
			if err != nil {
				return err
			}
			if !known {
				changed = true
				d.PoolUsers[pool] = []string{}
				if id != "" {
					if d.PoolIDs == nil {
						d.PoolIDs = make(map[string]string)
					}
					d.PoolIDs[pool] = id
				}
			}
			for _, name := range names {
				if slices.Contains(assigned, name) {
					continue
				}
				dest := model.HomePath(pool, name)
				// A newly imported home or orphan is visible for administrator recovery,
				// but is never automatically assigned to a matching new login.
				if prev.Referenced(dest) {
					continue
				}
				if e := makeDir(users, name); e != nil {
					if errors.Is(e, os.ErrExist) {
						if selected && pool == d.HomePool {
							return fmt.Errorf("已有同名目录 %s，请先由管理员整理原文件", dest)
						}
						continue
					}
					return fmt.Errorf("创建个人目录 %s 失败：%w", dest, e)
				}
				created = append(created, madeDir{users, name})
				changed = true
				d.PoolUsers[pool] = append(d.PoolUsers[pool], name)
				fs.invalidate(dest)
			}
			sort.Strings(d.PoolUsers[pool])
			if d.HomePool == "" {
				d.HomePool = pool
				changed = true
			}
		}
		if !explicit && !changed {
			return errUnchanged
		}
		return nil
	})
	if errors.Is(err, errUnchanged) {
		return nil
	}
	if err != nil {
		for i := len(created) - 1; i >= 0; i-- {
			_ = remove(created[i].root, created[i].name, true)
		}
	} else {
		current := fs.store.Snapshot()
		for home, q := range fs.quotas {
			if root, limit := current.Capacity(home); root != home || limit != q.limit {
				delete(fs.quotas, home)
			}
		}
	}
	return err
}

// VisibleHomes is derived from current permissions, device identities and the
// account's private view, including for administrators.
func (fs *FS) VisibleHomes(user string) []Entry {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	d := fs.store.Snapshot()
	user = strings.TrimPrefix(user, "personal:")
	out := []Entry{}
	for _, home := range d.Homes(user) {
		if v, e := fs.stat("personal:"+user, home, d); e == nil && v.Dir {
			out = append(out, v)
		}
	}
	return out
}
