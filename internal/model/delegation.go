package model

import (
	"errors"
	"slices"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// ToolPlan contains scheduling and invalidation state only. Neither a
// client nor a saved plan can point the scanner at a different directory.
type ToolPlan struct {
	Interval   int    `json:"interval"`
	Generation string `json:"generation"`
	Epoch      uint64 `json:"epoch"`
}
type ToolScope struct {
	ToolPlan
	User   string
	ID     string
	Source string
}

func ToolKey(user, id string) string  { return user + ":" + id }
func (g ToolScope) Key() string       { return ToolKey(g.User, g.ID) }
func (g ToolScope) Principal() string { return "tool:" + g.Key() }
func (s *State) Tool(user, id string) ToolScope {
	return ToolScope{s.Tools[ToolKey(user, id)], user, id, s.Home(user)}
}
func ValidInterval(n int) bool { return n == 0 || n >= 5 && n <= 10080 }
func (s *State) validateTools() error {
	for key, g := range s.Tools {
		user, id, _ := strings.Cut(key, ":")
		if _, ok := s.Users[user]; !ok || !Plugin(id) || !ValidInterval(g.Interval) || g.Epoch == 0 || !secure.Hex(g.Generation, 16) {
			return errors.New("存储工具计划无效")
		}
	}
	return nil
}

func (s *State) CheckTool(g ToolScope) error {
	u, ok := s.Users[g.User]
	if !ok || u.Disabled || !Plugin(g.ID) || g != s.Tool(g.User, g.ID) {
		return errors.New("账户或扫描范围已变化，请刷新")
	}
	if g.Source == "" {
		return errors.New("尚未设置默认存储池")
	}
	if !s.Can("personal:"+g.User, g.Source, Browse|Read) {
		return errors.New("个人目录缺少浏览或读取权限")
	}
	return nil
}

// Require Read before even opening or statting an entry. The index worker
// only receives metadata, and never has a file-content capability.
func (s *State) toolRights(key, p string, why *Decision) Access {
	user, id, _ := strings.Cut(key, ":")
	g := s.Tool(user, id)
	if g.Generation == "" || !Plugin(id) || g.Source == "" || !Under(g.Source, p) {
		return 0
	}
	if why != nil {
		why.Root = g.Source
		why.Role = "tool"
		why.Scope = "home"
	}
	if !s.Can("personal:"+user, p, Browse|Read) {
		return 0
	}
	if id == "index" {
		return Browse
	}
	return Browse | Read
}

// Invalidate a previous report even for revoke followed by re-grant.
// Keep the integrity reference private across ordinary permission changes,
// but rotate its identity when the home itself moves to a different pool.
func (s *State) reconcileTools(prev *State) error {
	changed := make(map[string]bool)
	sameRules := slices.Equal(s.Rules, prev.Rules)
	for key, g := range s.Tools {
		prior, ok := prev.Tools[key]
		if !ok || prior.Generation != g.Generation {
			continue
		}
		user, _, _ := strings.Cut(key, ":")
		if prev.Home(user) != s.Home(user) {
			g.Generation = secure.Random(16)
			g.Epoch = 1
			s.Tools[key] = g
			continue
		}
		different, known := changed[user]
		if !known {
			a, b := prev.Users[user], s.Users[user]
			different = a.Disabled != b.Disabled || a.Role != b.Role || !slices.Equal(a.Groups, b.Groups)
			if !different && !sameRules {
				applicable := func(st *State) []Rule {
					var rules []Rule
					home := st.Home(user)
					for _, r := range st.Rules {
						if !(Under(r.Path, home) || Under(home, r.Path)) {
							continue
						}
						if r.Subject == "*" || r.Subject == "user:"+user || strings.HasPrefix(r.Subject, "group:") && slices.Contains(st.Users[user].Groups, r.Subject[6:]) {
							rules = append(rules, r)
						}
					}
					return rules
				}
				different = !slices.Equal(applicable(prev), applicable(s))
			}
			changed[user] = different
		}
		if different {
			g.Epoch = prior.Epoch + 1
			if !s.Can("personal:"+user, s.Home(user), Browse|Read) {
				g.Interval = 0
			}
			s.Tools[key] = g
		}
	}
	return nil
}
