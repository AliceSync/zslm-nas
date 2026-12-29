package market

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/appsvc"
	"github.com/AliceSync/zslm-nas/internal/model"
)

const maxWorkers = 32
const socketPath = "/run/zslm-nas-agent/apps/"

type worker struct {
	stateKey string
	mu       sync.Mutex
	id       string
	name     string
	live     bool
	used     time.Time
}

func unit(ctx context.Context, action, token string) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	unit := "zslm-nas-app@" + token
	args := []string{action, unit + ".socket"}
	if action == "stop" {
		args = append(args, unit+".service")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}
	if cmd.Run() != nil {
		return errors.New("应用隔离单元操作失败，请检查系统服务与资源限制")
	}
	return nil
}
func (m *Manager) retire(ctx context.Context, w *worker) error {
	if w.live && !m.demo {
		if e := unit(ctx, "stop", w.name); e != nil {
			return e
		}
	}
	w.live = false
	if !m.demo {
		if e := os.RemoveAll(m.path("work", w.name)); e != nil {
			return e
		}
	}
	return nil
}

// stop is called under the writer lock, after all active calls have returned.
func (m *Manager) stop(ctx context.Context, id string) error {
	return m.stopOwner(ctx, id, "")
}
func (m *Manager) stopOwner(ctx context.Context, id, key string) error {
	m.workers.Lock()
	defer m.workers.Unlock()
	for k, w := range m.pool {
		if w.id == id && (key == "" || w.stateKey == key) {
			if e := m.retire(ctx, w); e != nil {
				return e
			}
			delete(m.pool, k)
		}
	}
	return nil
}
func (m *Manager) get(ctx context.Context, id, token string) (*worker, error) {
	m.workers.Lock()
	defer m.workers.Unlock()
	w := m.pool[token]
	if w == nil {
		if len(m.pool) >= maxWorkers {
			var old *worker
			for _, x := range m.pool {
				if (old == nil || x.used.Before(old.used)) && x.mu.TryLock() {
					if old != nil {
						old.mu.Unlock()
					}
					old = x
				}
			}
			if old == nil {
				return nil, errLimit
			}
			e := m.retire(ctx, old)
			old.mu.Unlock()
			if e != nil {
				return nil, e
			}
			delete(m.pool, old.name)
		}
		w = &worker{id: id, name: token}
		m.pool[token] = w
	}
	if !w.mu.TryLock() {
		return nil, errors.New("同一应用正在处理上一项操作")
	}
	w.used = time.Now()
	return w, nil
}
func (m *Manager) prepare(ctx context.Context, w *worker, p Package) error {
	cache, e := m.installedCode(p)
	if e != nil {
		return e
	}
	// Only the verified executable is linked into a user-specific sandbox.
	// Neither personal data nor configuration is mounted into the process.
	root := m.path("work", w.name)
	if e = os.RemoveAll(root); e != nil {
		return e
	}
	if e = os.Mkdir(root, 0755); e != nil {
		return e
	}
	for _, d := range []string{"dev", "etc", "run", "proc", "sys", "tmp"} {
		if e = os.Mkdir(m.path("work", w.name, d), 0755); e != nil {
			return e
		}
	}
	if e = os.Link(cache, m.path("work", w.name, "service")); e != nil {
		return e
	}
	w.live = true
	if e = unit(ctx, "start", w.name); e != nil {
		_ = m.retire(context.Background(), w)
		return e
	}
	return nil
}
func (m *Manager) invoke(ctx context.Context, p Package, generation string, location Location, private string, r gnapp.Request, check bool) (gnapp.Page, error) {
	// Do not put account names in unit names, journals or filesystem paths.
	token := gnapp.Hash([]byte(p.ID + "\x00" + p.Digest + "\x00" + r.User + "\x00" + generation))[:24]
	w, e := m.get(ctx, p.ID, token)
	if e != nil {
		return gnapp.Page{}, e
	}
	defer w.mu.Unlock()
	w.stateKey = stateID(p.ID, r.User)
	var config, data pinned
	if !check {
		config, e = m.dirFor(p.ID, Location{}, true, true)
		if e != nil {
			return gnapp.Page{}, e
		}
		defer config.Close()
		r.Config, e = config.load(w.stateKey)
		if e != nil || len(r.Config) > gnapp.MaxConfig {
			return gnapp.Page{}, errPolicy
		}
		if private == "read" || private == "write" {
			data, e = m.dirFor(p.ID, location, false, private == "write" && location.Generation == "")
			if e != nil && (location.Generation != "" || !os.IsNotExist(e)) {
				return gnapp.Page{}, e
			}
			if e == nil {
				defer data.Close()
				r.Data, e = data.load(w.stateKey)
				if e != nil {
					return gnapp.Page{}, e
				}
			}
		}
	}
	var page gnapp.Page
	if m.demo {
		if !p.Builtin {
			return page, os.ErrPermission
		}
		page = appsvc.Handle(r)
	} else {
		if !w.live {
			if e = m.prepare(ctx, w, p); e != nil {
				return page, e
			}
		}
		page, e = gnapp.Call(ctx, socketPath+w.name+".sock", r)
		if e != nil || check && page.Title != "ready" {
			_ = m.retire(context.Background(), w)
			return gnapp.Page{}, errors.New("应用未能通过启动检查或响应异常，请核对该应用与隔离单元")
		}
		if check {
			if e = m.retire(ctx, w); e != nil {
				return gnapp.Page{}, e
			}
			return gnapp.Page{}, nil
		}
	}
	if e = page.Validate(); e != nil {
		return gnapp.Page{}, e
	}
	if page.Error != "" {
		return gnapp.Page{}, errors.New(page.Error)
	}
	if len(page.Export) > 0 && (!slices.Contains(p.Permissions, "create") || r.Action != "export") {
		return gnapp.Page{}, os.ErrPermission
	}
	if len(page.Export) > 0 && !utf8.Valid(page.Export) {
		return gnapp.Page{}, gnapp.ErrResponse
	}
	if page.Save {
		if private != "write" || data.File == nil {
			return gnapp.Page{}, errors.New("应用未获得个人数据写入权限，请在应用设置中调整")
		}
		if e = data.save(w.stateKey, page.Data); e != nil {
			return gnapp.Page{}, e
		}
	}
	if page.SaveConfig {
		if e = config.save(w.stateKey, page.Config); e != nil {
			return gnapp.Page{}, e
		}
	}
	page.Config = nil
	page.SaveConfig = false
	page.Data = nil
	page.Save = false
	return page, nil
}
func (m *Manager) call(ctx context.Context, s registry, v Request) (Reply, error) {
	p, ok := s.Installed[v.ID]
	if !ok || !p.Enabled || s.suspended(p.Key) || p.Builtin && m.catalog(s)[v.ID].Digest != v.Digest || v.Digest != p.Digest || v.Generation == "" || len(v.Generation) > 128 {
		return Reply{}, errBlocked
	}
	r := v.Call
	if r == nil || r.App != p.ID || !model.Name(r.User) || r.Action == "ping" || r.Data != nil || r.Config != nil || r.Validate() != nil {
		return Reply{}, os.ErrPermission
	}
	if r.Action == "tick" && (!slices.Contains(p.Permissions, "background") || r.Input != "" || r.Item != "" || r.Selected != "" || len(r.Content) != 0) {
		return Reply{}, os.ErrPermission
	}
	if (len(r.Files) > 0 || r.More) && !slices.Contains(p.Permissions, "list") || (r.Selected != "" || len(r.Content) > 0) && !slices.Contains(p.Permissions, "read") || strings.Contains(r.Selected, "/") {
		return Reply{}, os.ErrPermission
	}
	page, e := m.invoke(ctx, p.Package, v.Generation, s.Locations[p.ID], v.Private, *r, false)
	if e != nil {
		return Reply{}, e
	}
	return Reply{Page: &page}, nil
}
