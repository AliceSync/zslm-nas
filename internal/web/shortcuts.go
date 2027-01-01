package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

// A shortcut points at an application or a directory in a specific file
// view. It never stores a command, a URL, a mount point or a capability.
type shortcut struct {
	App  string `json:"app"`
	Path string `json:"path,omitempty"`
}
type layout struct {
	Token   string     `json:"token"`
	Desktop []shortcut `json:"desktop"`
	Dock    []shortcut `json:"dock"`
}
type shortcutChange struct {
	Token  string   `json:"token"`
	Place  string   `json:"place"`
	Action string   `json:"action"`
	Item   shortcut `json:"item"`
	Index  int      `json:"index"`
}

const maxPins = 24

// Keep disk I/O out of idle desktop polls. Never return the raw layout.
// Only the token of the account's filtered view is included in /overview.
type shortcutBook struct {
	sync.Mutex
	raw     layout
	visible layout
	policy  uint64
	files   uint32
}

func (s *Server) book(user string) *shortcutBook {
	b, _ := s.shortcuts.LoadOrStore(user, new(shortcutBook))
	return b.(*shortcutBook)
}
func defaults(admin bool) layout {
	apps := func(ids ...string) []shortcut {
		list := make([]shortcut, 0, len(ids))
		for _, id := range ids {
			list = append(list, shortcut{App: id})
		}
		return list
	}
	if admin {
		return layout{Desktop: apps("files", "adminfiles", "storage", "system", "trash"), Dock: apps("dashboard", "files", "storage", "system", "vm", "terminal", "settings")}
	}
	return layout{Desktop: apps("files", "events", "trash", "settings"), Dock: apps("dashboard", "files", "settings")}
}
func allowedApp(id string, admin bool) bool {
	switch id {
	case "dashboard", "files", "sync", "events", "settings", "plugins", "trash", "shop":
		return true
	case "adminfiles", "storage", "system", "docker", "vm", "terminal", "services", "policy", "autotask":
		return admin
	}
	return false
}
func (s *Server) canPin(a session, p shortcut) bool {
	if !allowedApp(p.App, a.Admin) {
		return false
	}
	if p.Path == "" {
		return true
	}
	if p.App != "files" && p.App != "adminfiles" || !model.Clean(p.Path) || p.Path == "/" {
		return false
	}
	who := a.User
	if p.App == "files" {
		who = "personal:" + a.User
	}
	v, err := s.files.Stat(who, p.Path)
	return err == nil && v.Dir
}
func (s *Server) visibleLayout(a session, b *shortcutBook) layout {
	revision := s.store.Snapshot().Revision
	files := s.files.ChangeID()
	filter := func(list []shortcut) []shortcut {
		out := make([]shortcut, 0, len(list))
		for _, item := range list {
			if !slices.Contains(out, item) && s.canPin(a, item) {
				out = append(out, item)
			}
		}
		return out
	}
	result := layout{Desktop: filter(b.raw.Desktop), Dock: filter(b.raw.Dock)}
	// A policy update halfway through the reads invalidates the whole result.
	if s.store.Snapshot().Revision != revision {
		b.visible = layout{}
		return layout{}
	}
	data, _ := json.Marshal(result)
	result.Token = secure.Digest(b.raw.Token + string(data))
	b.visible, b.policy, b.files = result, revision, files
	return result
}
func (s *Server) shortcutTag(a session) string {
	cached, ok := s.shortcuts.Load(a.User)
	if !ok {
		return ""
	}
	b := cached.(*shortcutBook)
	if !b.TryLock() {
		return ""
	}
	defer b.Unlock()
	if b.raw.Token == "" {
		return ""
	}
	if b.policy != s.store.Snapshot().Revision || b.files != s.files.ChangeID() {
		s.visibleLayout(a, b)
	}
	return b.visible.Token
}

func (s *Server) changeLayout(a session, current layout, in shortcutChange) (layout, error) {
	if !secure.Same(current.Token, in.Token) {
		return layout{}, vault.ErrChanged
	}
	var list, reset []shortcut
	def := defaults(a.Admin)
	switch in.Place {
	case "desktop":
		list, reset = current.Desktop, def.Desktop
	case "dock":
		list, reset = current.Dock, def.Dock
	default:
		return layout{}, os.ErrInvalid
	}
	list = slices.Clone(list)
	index := slices.Index(list, in.Item)
	switch in.Action {
	case "add":
		if !s.canPin(a, in.Item) {
			return layout{}, os.ErrPermission
		}
		if index != -1 {
			return layout{}, os.ErrExist
		}
		if len(list) >= maxPins {
			return layout{}, errors.New("每处最多固定 24 个应用或文件夹")
		}
		list = append(list, in.Item)
	case "remove", "move":
		if index < 0 {
			return layout{}, os.ErrNotExist
		}
		list = slices.Delete(list, index, index+1)
		if in.Action == "move" {
			if in.Index < 0 || in.Index > len(list) {
				return layout{}, os.ErrInvalid
			}
			list = slices.Insert(list, in.Index, in.Item)
		}
	case "reset":
		list = reset
	default:
		return layout{}, os.ErrInvalid
	}
	if in.Place == "desktop" {
		current.Desktop = list
	} else {
		current.Dock = list
	}
	current.Token = secure.Random(16)
	return current, nil
}

func (s *Server) shortcutAPI(w http.ResponseWriter, r *http.Request, a session) (_ any, err error) {
	var in shortcutChange
	if r.Method == "POST" {
		// Record the action, never the chosen path, app or opaque revision.
		defer func() {
			place := map[string]string{"desktop": "桌面", "dock": "Dock"}[in.Place]
			action := map[string]string{"add": "添加", "remove": "移除", "move": "排序", "reset": "重置"}[in.Action]
			if action == "" {
				action = "修改"
			}
			s.audit.result(a.User, ip(r), "个人设置 · "+action+"快捷方式", place, err)
		}()
		if err := input(w, r, &in); err != nil {
			return nil, err
		}
	}
	b := s.book(a.User)
	b.Lock()
	defer b.Unlock()
	file := filepath.Join(s.dir, "shortcuts", a.User+".json")
	if b.raw.Token == "" {
		var initial layout
		err := secure.LoadBounded(file, &initial, 1<<20)
		if errors.Is(err, os.ErrNotExist) {
			initial = defaults(a.Admin)
			initial.Token = secure.Random(16)
		} else if err != nil || !secure.Hex(initial.Token, 16) || len(initial.Desktop) > maxPins || len(initial.Dock) > maxPins {
			return nil, errors.New("快捷方式文件无效，请检查个人配置")
		}
		b.raw = initial
	}
	if err := s.alive(a); err != nil {
		return nil, err
	}
	visible := s.visibleLayout(a, b)
	if visible.Token == "" {
		return nil, vault.ErrChanged
	}
	if r.Method == "GET" {
		return visible, nil
	}
	next, err := s.changeLayout(a, visible, in)
	if err != nil {
		return nil, err
	}
	if err = s.alive(a); err != nil {
		return nil, err
	}
	if s.store.Snapshot().Revision != b.policy {
		return nil, vault.ErrChanged
	}
	if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return nil, err
	}
	if err = secure.Save(file, next); err != nil {
		return nil, err
	}
	b.raw = next
	result := s.visibleLayout(a, b)
	if result.Token == "" {
		return nil, vault.ErrChanged
	}
	return result, nil
}
