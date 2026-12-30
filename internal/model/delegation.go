package model

import (
	"errors"
	"path"
	"slices"
	"strings"
)

// A built-in application is constrained first by its own operation,
// then by the user's personal (never administrative) file view.
func SourceRights(id string) Access {
	switch id {
	case "index":
		return Browse
	case "dedup", "verify":
		return Browse | Read
	}
	return 0
}

func (g Grant) validScope() bool {
	if !Name(g.User) || !Clean(g.Source) || g.Source == "/" || len(g.Exclude) > 32 {
		return false
	}
	if g.Output != "" && (!Clean(g.Output) || g.Output == "/" || Under(g.Source, g.Output) || Under(g.Output, g.Source)) {
		return false
	}
	for i, p := range g.Exclude {
		if !Clean(p) || !Under(g.Source, p) || p == g.Source {
			return false
		}
		for _, prev := range g.Exclude[:i] {
			if Under(prev, p) || Under(p, prev) {
				return false
			}
		}
	}
	return true
}

// CheckGrant validates both roots within the same policy snapshot. A saved
// grant may be disabled after a revocation, but cannot silently reactivate.
func (s *State) CheckGrant(id string, g Grant) error {
	if !Plugin(id) || !g.validScope() {
		return errors.New("请选择用户和独立的输入、报告目录。排除项必须位于输入目录内，最多 32 项且不能重叠")
	}
	owner, ok := s.Users[g.User]
	if !ok || owner.Disabled {
		return errors.New("授权用户不存在或已停用")
	}
	who := "personal:" + g.User
	if !s.Can(who, g.Source, SourceRights(id)) {
		if id == "index" {
			return errors.New("授权用户在“我的文件”中没有输入目录的浏览权限")
		}
		return errors.New("授权用户在“我的文件”中需要对输入目录有浏览与读取权限")
	}
	if g.Output != "" && !s.Can(who, g.Output, Browse|Create) {
		return errors.New("授权用户在“我的文件”中需要对报告目录有浏览和新建权限")
	}
	return nil
}
func (s *State) applicationRights(id, p string, why *Decision) Access {
	g := s.Plugins[id]
	if why != nil {
		why.Role = "application"
		why.Disabled = !g.Enabled
		why.Scope = "outside"
	}
	if !g.Enabled || !Plugin(id) || !Name(g.User) || g.Source == "" || g.Source == "/" {
		return 0
	}
	var cap Access
	switch {
	case Under(g.Source, p):
		if why != nil {
			why.Scope = "source"
			why.Root = g.Source
		}
		if slices.ContainsFunc(g.Exclude, func(ex string) bool { return Under(ex, p) }) {
			return 0
		}
		cap = SourceRights(id)
	case g.Output != "" && (p == g.Output || path.Dir(p) == g.Output):
		if why != nil {
			why.Scope = "output"
			why.Root = g.Output
		}
		cap = Browse | Create
	default:
		return 0
	}
	personal := "personal:" + g.User
	// Rights is also used for directory listing. Check parent traversal all
	// the way to / in the personal view even when the delegated root is deep.
	if !s.Can(personal, p, Browse) {
		return 0
	}
	allowed := s.Rights(personal, p) & cap
	if why != nil {
		why.Granted = allowed
		why.Denied = cap &^ allowed
	}
	return allowed
}

func (g Grant) relevantRules(s *State) []Rule {
	var matched []Rule
	for _, r := range s.Rules {
		if r.Subject != "*" && r.Subject != "user:"+g.User && !(strings.HasPrefix(r.Subject, "group:") && slices.Contains(s.Users[g.User].Groups, r.Subject[6:])) {
			continue
		}
		if Under(r.Path, g.Source) || Under(g.Source, r.Path) || g.Output != "" && (Under(r.Path, g.Output) || Under(g.Output, r.Path)) {
			matched = append(matched, r)
		}
	}
	return matched
}
func (g Grant) affected(old, next *State) bool {
	a, b := old.Users[g.User], next.Users[g.User]
	if old.HomePool != next.HomePool || a.Disabled != b.Disabled || a.Role != b.Role || !slices.Equal(a.Groups, b.Groups) {
		return true
	}
	// Creation of a named folder adds a privacy boundary on every volume.
	for _, root := range []string{g.Source, g.Output} {
		if root == "" {
			continue
		}
		if old.NamedFolder(root) != next.NamedFolder(root) {
			return true
		}
		if path.Dir(root) == "/" && old.HomePool != "" {
			if len(old.Users) != len(next.Users) {
				return true
			}
			for user := range old.Users {
				if _, exists := next.Users[user]; !exists {
					return true
				}
			}
		}
	}
	return !slices.Equal(old.Rules, next.Rules) && !slices.Equal(g.relevantRules(old), g.relevantRules(next))
}

// Advance even on a revoke-and-regrant cycle. A task that started before
// the first change must never finish under an unrelated new authorization.
// Keep the integrity baseline separate from this short-lived authority.
func (s *State) reconcileApplications(prev *State) error {
	for id, g := range s.Plugins {
		old, exists := prev.Plugins[id]
		if !exists || old.Generation != g.Generation {
			if err := s.CheckGrant(id, g); err != nil {
				return err
			}
			g.Epoch = 1
		} else {
			if g.Source != old.Source || g.Output != old.Output || g.User != old.User || !slices.Equal(g.Exclude, old.Exclude) {
				return errors.New("应用权限变更必须重新授权")
			}
			g.Epoch = old.Epoch
			if g.affected(prev, s) {
				g.Epoch++
				if s.CheckGrant(id, g) != nil {
					g.Enabled = false
				}
			}
			if g.Enabled && !old.Enabled {
				if err := s.CheckGrant(id, g); err != nil {
					return err
				}
			}
		}
		s.Plugins[id] = g
	}
	return nil
}
