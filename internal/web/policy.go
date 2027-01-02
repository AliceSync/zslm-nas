package web

import (
	"errors"
	"maps"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type publicUser struct {
	Limits    map[string]int64 `json:"limits,omitempty"`
	Homes     []string         `json:"homes,omitempty"`
	Home      string           `json:"home"`
	Quota     int64            `json:"quota"`
	Downloads bool             `json:"downloads,omitempty"`
	Name      string           `json:"name"`
	Role      string           `json:"role"`
	Groups    []string         `json:"groups"`
	Disabled  bool             `json:"disabled"`
	MFA       bool             `json:"mfa"`
	SFTP      bool             `json:"sftp"`
}

func (s *Server) policyInfo(view string) any {
	data := s.store.Snapshot()
	if view == "subjects" {
		type subject struct {
			Name     string `json:"name"`
			Role     string `json:"role"`
			Disabled bool   `json:"disabled"`
		}
		users := make([]subject, 0, len(data.Users))
		for k, u := range data.Users {
			users = append(users, subject{k, u.Role, u.Disabled})
		}
		sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
		return map[string]any{"users": users, "groups": data.Groups}
	}
	list := []publicUser{}
	for k, u := range data.Users {
		var limits map[string]int64
		var homes []string
		if view != "compact" {
			limits = data.Limits(k)
			homes = data.Homes(k)
		}
		list = append(list, publicUser{limits, homes, data.Home(k), u.Quota, s.extra != nil && u.Downloads, k, u.Role, u.Groups, u.Disabled, u.MFA != "" || u.EmailOTP, len(u.SFTP) > 0})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	out := map[string]any{"users": list, "homePool": data.HomePool, "groups": data.Groups, "revision": data.Revision}
	if view == "compact" {
		counts := make(map[string]int)
		for _, rule := range data.Rules {
			if strings.HasPrefix(rule.Subject, "group:") {
				counts[rule.Subject]++
			}
		}
		out["groupRules"], out["ruleCount"] = counts, len(data.Rules)
	} else {
		out["rules"] = data.Rules
	}
	return out
}

const rulesPerPage = 16

// Rule and home pages use the same immutable state as the visible users
// and groups. Edits still name the subject and path and check the revision.
// Pool labels are UI hints for filtering only, never authorization inputs.
func policyPage(d *model.State, r *http.Request) (any, error) {
	q := r.URL.Query()
	if q.Get("revision") != strconv.FormatUint(d.Revision, 10) {
		return nil, errors.New("策略已更新，请刷新后重试")
	}
	start, err := strconv.Atoi(q.Get("start"))
	term := strings.TrimSpace(q.Get("q"))
	if err != nil || start < 0 || start > 4096 || start%rulesPerPage != 0 || len(term) > 2048 || !utf8.ValidString(term) || len(q["pool"]) > 256 {
		return nil, errors.New("权限列表查询参数无效")
	}
	ids := map[string]bool{}
	for _, name := range q["pool"] {
		if !model.Name(name) {
			return nil, errors.New("存储池名称无效")
		}
		ids[name] = true
	}
	word := strings.ToLower(term)
	if q.Get("view") == "homes" {
		return homePage(d, r, start, word, ids)
	}
	hits := make([]int, 0, len(d.Rules))
	for i, v := range d.Rules {
		if word != "" {
			pool, _, _ := strings.Cut(strings.TrimPrefix(v.Path, "/"), "/")
			label := "所有用户的个人视图"
			if kind, name, ok := strings.Cut(v.Subject, ":"); ok {
				label = "用户 · " + name
				if kind == "group" {
					label = "组 · " + name
				}
			}
			if !ids[pool] && !strings.Contains(v.Subject, word) && !strings.Contains(label, word) && !strings.Contains(strings.ToLower(v.Path), word) {
				continue
			}
		}
		hits = append(hits, i)
	}
	// Clamp after deleting the last rule on the current page.
	start = min(start, (max(len(hits)-1, 0)/rulesPerPage)*rulesPerPage)
	type row struct {
		Index int        `json:"index"`
		Rule  model.Rule `json:"rule"`
	}
	page := make([]row, 0, rulesPerPage)
	for _, i := range hits[start:min(start+rulesPerPage, len(hits))] {
		page = append(page, row{i, d.Rules[i]})
	}
	return map[string]any{"start": start, "total": len(hits), "items": page}, nil
}

// Only the first two matching homes of each visible user go over the wire.
// Opening that user's quota view loads their complete list independently.
func homePage(d *model.State, r *http.Request, start int, word string, ids map[string]bool) (any, error) {
	type residence struct {
		Path  string `json:"path"`
		Limit int64  `json:"limit"`
	}
	type row struct {
		Index   int         `json:"index"`
		Name    string      `json:"name"`
		Count   int         `json:"count"`
		Matches int         `json:"matches"`
		Preview []residence `json:"preview"`
	}
	if start > 512 {
		return nil, errors.New("个人目录页码无效")
	}
	var hits []row
	for index, name := range slices.Sorted(maps.Keys(d.Users)) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		all := word == "" || strings.Contains(name, word)
		homes := d.Homes(name)
		item := row{Index: index, Name: name, Count: len(homes), Preview: make([]residence, 0, 2)}
		for _, home := range homes {
			pool, _, _ := strings.Cut(home[1:], "/")
			if !all && !ids[pool] && !strings.Contains(home, word) {
				continue
			}
			item.Matches++
			if len(item.Preview) < 2 {
				item.Preview = append(item.Preview, residence{home, d.Users[name].Limit(pool)})
			}
			if all && len(item.Preview) == 2 {
				item.Matches = len(homes)
				break
			}
		}
		if all || item.Matches > 0 {
			hits = append(hits, item)
		}
	}
	start = min(start, max(0, len(hits)-1)/rulesPerPage*rulesPerPage)
	if hits == nil {
		hits = []row{}
	}
	return map[string]any{"start": start, "total": len(hits), "items": hits[start:min(start+rulesPerPage, len(hits))]}, nil
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	view := r.URL.Query().Get("view")
	if r.Method == http.MethodGet {
		if view == "rules" || view == "homes" {
			return policyPage(s.store.Snapshot(), r)
		}
		if view == "subjects" {
			return s.policyInfo(view), nil
		}
	}
	if view != "" && view != "compact" {
		return nil, errors.New("未知权限视图")
	}
	if r.Method == http.MethodGet {
		return s.policyInfo(view), nil
	}
	var in struct {
		Pool        string     `json:"pool"`
		Quota       int64      `json:"quota"`
		Downloads   bool       `json:"downloads"`
		Action      string     `json:"action"`
		Name        string     `json:"name"`
		Role        string     `json:"role"`
		Groups      []string   `json:"groups"`
		Disabled    bool       `json:"disabled"`
		NewPassword string     `json:"newPassword"`
		Rule        model.Rule `json:"rule"`
		Revision    uint64     `json:"revision"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	if in.Downloads && s.extra == nil {
		return nil, os.ErrPermission
	}
	var paths []string
	if in.Action == "rule" {
		paths = []string{in.Rule.Path}
	}
	var pw secure.Password
	if in.Action == "addUser" || in.Action == "resetPassword" {
		p, e := secure.NewPassword(in.NewPassword)
		if e != nil {
			return nil, e
		}
		pw = p
	}
	s.systemMu.Lock()
	defer s.systemMu.Unlock()
	if _, ok := s.valid(a.ID, false); !ok {
		return nil, errExpired
	}
	e := s.files.Policy(paths, false, func(d *model.State) error {
		if d.Revision != in.Revision {
			return errors.New("策略已更新，请刷新后重试")
		}
		if !model.Name(in.Name) && in.Action != "rule" && in.Action != "removeRule" {
			return errors.New("名称须为小写字母开头的 1 至 31 位字母、数字、下划线或短横线")
		}
		switch in.Action {
		case "homePool":
			if d.HomePool == in.Name {
				return errors.New("已是当前默认存储池")
			}
			d.HomePool = in.Name
		case "quota":
			u, ok := d.Users[in.Name]
			if !ok {
				return os.ErrNotExist
			}
			if !d.HasHome(in.Pool, in.Name) {
				return errors.New("请指定该用户拥有个人目录的存储池")
			}
			if u.PoolQuotas == nil {
				u.PoolQuotas = make(map[string]int64)
			}
			u.PoolQuotas[in.Pool] = in.Quota
			d.Users[in.Name] = u
		case "addGroup":
			d.Groups = append(d.Groups, in.Name)
		case "removeGroup":
			d.Groups = slices.DeleteFunc(d.Groups, func(v string) bool { return v == in.Name })
		case "addUser":
			if s.managed && in.Role == "admin" {
				if _, err := appliance.Credentials(in.NewPassword, ""); err != nil {
					return err
				}
			}
			if err := s.checkAccount(r, in.Name, false); err != nil {
				return err
			}
			if _, ok := d.Users[in.Name]; ok {
				return os.ErrExist
			}
			d.Users[in.Name] = model.Account{Quota: in.Quota, Role: in.Role, PendingSSH: s.managed && in.Role == "admin" && !in.Disabled, Downloads: s.extra != nil && in.Downloads && in.Role == "member", Disabled: in.Disabled, Groups: in.Groups, Password: pw, Revision: 1}
		case "revokeDevices":
			u, ok := d.Users[in.Name]
			if !ok {
				return os.ErrNotExist
			}

			u.SFTP = nil
			d.Users[in.Name] = u
		case "updateUser", "resetPassword", "clearMFA":
			u, ok := d.Users[in.Name]
			if !ok {
				return os.ErrNotExist
			}
			if in.Name == a.User {
				return errors.New("请使用个人安全设置，不能在此修改当前管理员")
			}
			if s.demo && in.Name == demoUser {
				return os.ErrPermission
			}
			if s.managed && u.Role == "admin" && in.Action == "resetPassword" {
				if _, err := appliance.Credentials(in.NewPassword, ""); err != nil {
					return err
				}
			}
			revoke := s.managed && u.Role == "admin" && (in.Action == "resetPassword" ||
				in.Action == "updateUser" && (in.Disabled || in.Role != "admin"))
			if in.Action == "updateUser" {
				if in.Role == "admin" && !in.Disabled && (u.Disabled || u.Role != "admin") {
					if err := s.checkAccount(r, in.Name, true); err != nil {
						return err
					}
				}
				u.Groups = in.Groups
				if d.Media != nil && d.Media.User == in.Name && (in.Role == "admin" || in.Disabled) {
					d.Media = nil
				}
				if in.Role != "member" || in.Disabled {
					for id, g := range d.Apps {
						if g.RunAs == in.Name {
							g.Every = 0
							g.RunAs = ""
							d.Apps[id] = g
						}
					}
				}
				if in.Role != "admin" || in.Disabled {
					u.PendingSSH = false
					u.SeparateSSH = false
				} else if u.Disabled || u.Role != "admin" {
					u.PendingSSH = s.managed
					u.SeparateSSH = false
				}
				u.Role = in.Role
				u.Downloads = s.extra != nil && in.Downloads && in.Role == "member"
				u.Disabled = in.Disabled
			} else if in.Action == "clearMFA" {
				u.MFA = ""
				u.EmailOTP = false
				u.Recovery = nil
				u.LastStep = 0
			} else {
				u.Password = pw
				u.SeparateSSH = false
				u.PendingSSH = s.managed && u.Role == "admin" && !u.Disabled
			}

			u.SFTP = nil
			u.Revision++
			d.Users[in.Name] = u
			if revoke {
				// Once Linux sessions and keys are revoked, we cannot restore
				// them. Reject invalid role/group changes before touching sshd.
				if err := d.Validate(); err != nil {
					return err
				}
				if _, err := s.osCall(r.Context(), "revoke", in.Name); err != nil {
					return err
				}
			}
		case "rule", "removeRule":
			d.Rules = slices.DeleteFunc(d.Rules, func(x model.Rule) bool { return x.Subject == in.Rule.Subject && x.Path == in.Rule.Path })
			if in.Action == "rule" {
				d.Rules = append(d.Rules, in.Rule)
			}
		default:
			return errors.New("未知权限操作")
		}
		return nil
	})
	target := in.Name
	if in.Action == "quota" {
		target = model.HomePath(in.Pool, in.Name) + " · " + strconv.FormatInt(in.Quota, 10) + " B"
	}
	if in.Rule.Path != "" {
		target = in.Rule.Subject + " " + in.Rule.Path
	}
	s.audit.result(a.User, ip(r), "权限 · "+in.Action, target, e)
	if e != nil {
		return nil, e
	}
	if in.Action == "updateUser" || in.Action == "resetPassword" || in.Action == "clearMFA" {
		if s.extra != nil {
			s.extra.revoke(in.Name)
		}
	}
	s.afterPolicy()
	return s.policyInfo(view), nil
}

func (s *Server) afterPolicy() {
	if s.plugins != nil {
		s.plugins.Reconcile()
	}
	s.pruneShares()
	s.sweep()
}

func (s *Server) access(r *http.Request) (any, error) {
	p := r.URL.Query().Get("path")
	who := r.URL.Query().Get("user")
	d := s.store.Snapshot()
	name, personal := strings.CutPrefix(who, "personal:")
	account, exists := d.Users[name]
	if personal && (!exists || account.Role != "admin") {
		return nil, os.ErrNotExist
	}
	if !model.Clean(p) || !exists {
		return nil, os.ErrNotExist
	}
	decision := d.Explain(who, p)
	return struct {
		Path string `json:"path"`
		User string `json:"user"`
		model.Decision
	}{p, who, decision}, nil
}
