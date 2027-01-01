package model

import (
	"errors"
	"slices"
	"strings"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const TaskService = "sys-autotask"

type Directory struct {
	Path   string `json:"path"`
	Access Access `json:"access"`
}
type Instance struct {
	ID          string            `json:"id"`
	App         string            `json:"app"`
	Digest      string            `json:"digest"`
	User        string            `json:"user"`
	Enabled     bool              `json:"enabled"`
	Directories []Directory       `json:"directories,omitempty"`
	Network     netcfg.AppNetwork `json:"network"`
	Notify      bool              `json:"notify,omitempty"`
	Every       int               `json:"every,omitempty"`
}

func (g Instance) Principal() string  { return "app:" + g.ID }
func (g Instance) Redacted() Instance { g.Network = g.Network.Redacted(); return g }
func (g Instance) UserPrincipal(p string) string {
	// Admin system directories require explicit scope. Else admins delegate
	// from the same personal view as ordinary accounts.
	parts := strings.Split(p, "/")
	if len(parts) >= 4 && parts[2] == "system" {
		return g.User
	}
	return "personal:" + g.User
}
func (s *State) Instance(id, user string) (Instance, bool) {
	for _, v := range s.Instances {
		if v.App == id && (v.User == user || id == TaskService) {
			return v, true
		}
	}
	return Instance{}, false
}
func (s *State) validateInstances() error {
	if len(s.Instances) > 512 {
		return errors.New("应用实例已达上限")
	}
	used := map[string]bool{}
	for id, g := range s.Instances {
		account, ok := s.Users[g.User]
		key := g.App + ":" + g.User
		if g.App == TaskService {
			key = g.App
		}
		if !ok || id != g.ID || !secure.Hex(id, 16) || !secure.Hex(g.Digest, 32) || used[key] || len(g.Directories) > 32 || !app.ID(g.App) && g.App != TaskService || !slices.Contains([]int{0, 15, 60, 360, 1440}, g.Every) {
			return errors.New("应用实例身份或授权范围无效")
		}
		if g.App == TaskService && (g.Every != 0 || g.Notify || account.Role != "admin") {
			return errors.New("附加组件需要管理员负责")
		}
		used[key] = true
		if e := g.Network.Check(); e != nil {
			return e
		}
		for i, d := range g.Directories {
			if !Clean(d.Path) || strings.Count(d.Path, "/") < 2 || d.Access&Browse == 0 || d.Access&^All != 0 {
				return errors.New("请选择池内具体目录和允许的读写操作")
			}
			parts := strings.Split(d.Path, "/")
			if len(parts) == 3 && (parts[2] == "user" || parts[2] == "system") {
				return errors.New("不能授权整个系统目录或用户根目录")
			}
			for _, other := range g.Directories[:i] {
				if Under(other.Path, d.Path) || Under(d.Path, other.Path) {
					return errors.New("应用授权目录不可重复或互相嵌套")
				}
			}
		}
	}
	return nil
}
func (s *State) instanceRights(id, p string) Access {
	g, ok := s.Instances[id]
	if !ok || !g.Enabled {
		return 0
	}
	a, ok := s.Users[g.User]
	if !ok || a.Disabled || g.App == TaskService && a.Role != "admin" {
		return 0
	}
	for _, dir := range g.Directories {
		if !Under(dir.Path, p) {
			continue
		}
		user := g.UserPrincipal(dir.Path)
		if !s.Can(user, p, Browse) {
			return 0
		}
		rights := s.Rights(user, p) & dir.Access
		if dir.Path == p {
			rights &^= Delete
		}
		return rights
	}
	return 0
}
func (s *State) CheckInstance(g Instance) error {
	if e := s.validateInstances(); e != nil {
		return e
	}
	a, ok := s.Users[g.User]
	if !ok || a.Disabled {
		return errors.New("账户不可用")
	}
	for _, dir := range g.Directories {
		need := dir.Access
		// Delete permissions apply to children, not the pinned grant root.
		if !s.Can(g.UserPrincipal(dir.Path), dir.Path, need&^Delete) {
			return errors.New("所选目录超出账户的实际权限")
		}
	}
	return nil
}
func (s *State) ActingUser(who string) string {
	if id, ok := strings.CutPrefix(who, "app:"); ok {
		return s.Instances[id].User
	}
	return strings.TrimPrefix(who, "personal:")
}
