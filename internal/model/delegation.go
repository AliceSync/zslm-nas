package model

import (
	"errors"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// ToolStorage pins service-generated content to a specific publication.
// A schedule must never redirect its previous reference after a policy edit.
type ToolStorage struct {
	Pool         string `json:"pool,omitempty"`
	Registration string `json:"registration,omitempty"`
	Inode        uint64 `json:"inode,omitempty"`
}

func (r ToolStorage) Valid() bool {
	return Name(r.Pool) && r.Pool != "local" && secure.Hex(r.Registration, 32) && r.Inode != 0
}

// An empty Subtree uses all readable owned roots. A nonempty path can
// only narrow that scope. A lost grant never falls back to all roots.
type ToolPlan struct {
	Storage    ToolStorage `json:"storage,omitzero"`
	Subtree    string      `json:"subtree,omitempty"`
	Interval   int         `json:"interval"`
	Generation string      `json:"generation"`
	Epoch      uint64      `json:"epoch"`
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
	plan := s.Tools[ToolKey(user, id)]
	var source string
	if plan.Subtree != "" {
		if s.ScanOwned(user, plan.Subtree) {
			source = plan.Subtree
		}
	} else if s.indexed() {
		if resolve := s.access.sources[user]; resolve != nil {
			source = resolve()
		}
	} else {
		source = strings.Join(s.collectToolRoots(user), "\n")
	}
	return ToolScope{plan, user, id, source}
}

// ScanOwned verifies the current owner and personal rights even for an
// administrator. A directory shared with this user does not become theirs.
func (s *State) ScanOwned(user, p string) bool {
	if !Name(user) || p == "/" || !Clean(p) {
		return false
	}
	f := s.Folder(p)
	who := "personal:" + user
	return f.Owner == user && f.OwnerPath != "" && s.Can(who, f.OwnerPath, Browse|Read) &&
		(f.OwnerPath == p || s.Can(who, p, Browse|Read))
}

// Clean rejects control characters. A canonical list keeps scope tokens
// comparable and covers changes to any one of the roots.
func (g ToolScope) Roots() []string {
	if g.Source == "" {
		return nil
	}
	return strings.Split(g.Source, "\n")
}
func (s *State) ToolRoots(user string) []string {
	if !s.indexed() {
		return s.collectToolRoots(user)
	}
	if resolve := s.access.sources[user]; resolve != nil {
		if src := resolve(); src != "" {
			return strings.Split(src, "\n")
		}
	}
	return []string{}
}
func (s *State) collectToolRoots(user string) []string {
	roots := s.Homes(user)
	if s.indexed() {
		roots = append(roots, s.access.owned[user]...)
	} else {
		for p, policy := range s.Folders {
			if policy.Owner == user {
				roots = append(roots, p)
			}
		}
	}
	slices.Sort(roots)
	out := []string{}
	listed := map[string]bool{}
outer:
	for _, p := range roots {
		// A prefix that is not a path component (e.g. /abc and /abc-old)
		// must never hide an independent tree.
		for here := p; here != "/" && here != "."; here = path.Dir(here) {
			if listed[here] {
				continue outer
			}
		}
		if !s.Can("personal:"+user, p, Browse|Read) {
			continue
		}
		listed[p] = true
		out = append(out, p)
	}
	return out
}
func ValidInterval(n int) bool { return n == 0 || n >= 5 && n <= 10080 }
func (s *State) validateTools() error {
	for key, g := range s.Tools {
		user, id, _ := strings.Cut(key, ":")
		if g.Storage != (ToolStorage{}) && !g.Storage.Valid() {
			return errors.New("存储工具的报告位置无效")
		}
		if _, ok := s.Users[user]; !ok || !Plugin(id) || g.Subtree != "" && (g.Subtree == "/" || !Clean(g.Subtree)) || !ValidInterval(g.Interval) || g.Epoch == 0 || !secure.Hex(g.Generation, 16) {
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
		return errors.New("暂无可读取的自有目录，请检查存储池和目录权限")
	}
	// A published snapshot only caches roots after checking both rights.
	// Equality with that snapshot's exact ToolScope was verified above.
	if s.indexed() {
		return nil
	}
	for _, root := range g.Roots() {
		if !s.Can("personal:"+g.User, root, Browse|Read) {
			return errors.New("个人目录缺少浏览或读取权限")
		}
	}
	return nil
}

// Require Read before even opening or statting an entry. The index worker
// only receives metadata, and never has a file-content capability.
func (s *State) toolRights(key, p string, why *Decision) Access {
	user, id, _ := strings.Cut(key, ":")
	g := s.Tools[key]
	if g.Subtree != "" && (!Under(g.Subtree, p) || !s.ScanOwned(user, g.Subtree)) {
		return 0
	}
	folder := s.Folder(p)
	if g.Generation == "" || !Plugin(id) || folder.Owner != user || folder.OwnerPath == "" || !s.Can("personal:"+user, folder.OwnerPath, Browse|Read) {
		return 0
	}
	if why != nil {
		why.Root = folder.OwnerPath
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

// Roots are sorted. Look for an exact ancestor or the first possible
// descendant, keeping siblings like /photos and /photos-old independent.
func intersectsToolRoots(roots []string, p string) bool {
	if len(roots) == 0 || p == "/" {
		return len(roots) > 0
	}
	for q := p; q != "/" && q != "."; q = path.Dir(q) {
		if _, ok := slices.BinarySearch(roots, q); ok {
			return true
		}
	}
	i, _ := slices.BinarySearch(roots, p+"/")
	return i < len(roots) && Under(p, roots[i])
}

// Invalidate a previous report even for revoke followed by re-grant.
// Keep the integrity reference private across ordinary permission changes,
// but rotate its identity when the home itself moves to a different pool.
func (s *State) reconcileTools(prev *State) error {
	changed := make(map[string]bool)
	sameRules := slices.Equal(s.Rules, prev.Rules)
	sameFolders := maps.Equal(s.Folders, prev.Folders)
	for key, g := range s.Tools {
		prior, ok := prev.Tools[key]
		if !ok || prior.Generation != g.Generation {
			continue
		}
		user, _, _ := strings.Cut(key, ":")
		homes := s.Homes(user)
		if prior.Subtree != g.Subtree || !slices.Equal(prev.Homes(user), homes) || slices.ContainsFunc(homes, func(root string) bool {
			pool, _, _ := strings.Cut(root[1:], "/")
			return prev.PoolIDs[pool] != s.PoolIDs[pool]
		}) {
			g.Generation = secure.Random(16)
			g.Epoch = 1
			if g.Subtree != "" {
				g.Interval = 0
			}
			s.Tools[key] = g
			continue
		}
		different, known := changed[user]
		if !known {
			a, b := prev.Users[user], s.Users[user]
			different = !sameFolders || a.Disabled != b.Disabled || a.Role != b.Role || !slices.Equal(a.Groups, b.Groups) || !slices.Equal(s.ToolRoots(user), prev.ToolRoots(user))
			if !different && !sameRules {
				applicable := func(st *State) []Rule {
					var rules []Rule
					roots := st.ToolRoots(user)
					for _, r := range st.Rules {
						if r.Subject != "*" && r.Subject != "user:"+user && !(strings.HasPrefix(r.Subject, "group:") && slices.Contains(st.Users[user].Groups, r.Subject[6:])) {
							continue
						}
						if intersectsToolRoots(roots, r.Path) {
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
			if len(s.ToolRoots(user)) == 0 || g.Subtree != "" && !s.ScanOwned(user, g.Subtree) {
				g.Interval = 0
			}
			s.Tools[key] = g
		}
	}
	return nil
}
