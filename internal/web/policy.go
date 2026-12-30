package web

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type publicUser struct {
	Home      string   `json:"home"`
	Quota     int64    `json:"quota"`
	Downloads bool     `json:"downloads,omitempty"`
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Groups    []string `json:"groups"`
	Disabled  bool     `json:"disabled"`
	MFA       bool     `json:"mfa"`
	SFTP      bool     `json:"sftp"`
}

func (s *Server) policyInfo() any {
	data := s.store.Snapshot()
	list := []publicUser{}
	for k, u := range data.Users {
		list = append(list, publicUser{data.Home(k), u.Quota, s.extra != nil && u.Downloads, k, u.Role, u.Groups, u.Disabled, u.MFA != "" || u.EmailOTP, len(u.SFTP) > 0})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return map[string]any{"users": list, "homePool": data.HomePool, "groups": data.Groups, "rules": data.Rules, "revision": data.Revision}
}
func (s *Server) policy(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if r.Method == http.MethodGet {
		return s.policyInfo(), nil
	}
	var in struct {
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
	prior := s.store.Snapshot()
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
			u.Quota = in.Quota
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
		case "revokeApps":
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
	if s.plugins != nil {
		s.plugins.Reconcile(r.Context(), prior)
		next := s.store.Snapshot()
		for id, g := range prior.Plugins {
			after, ok := next.Plugins[id]
			if ok && g.Enabled && !after.Enabled && after.Generation == g.Generation {
				s.audit.record(a.User, ip(r), "应用权限 · 自动停用", id+" · "+g.User, true)
			}
		}
	}
	s.pruneShares()
	s.sweep()
	return s.policyInfo(), nil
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

// This administrator-only picker has no path for requesting a different
// user's content. It lists only directories visible in their personal view.
func (s *Server) applicationDirectories(r *http.Request) (any, error) {
	q := r.URL.Query()
	name, p := q.Get("user"), q.Get("path")
	snap := s.store.Snapshot()
	u, ok := snap.Users[name]
	if !ok || u.Disabled || !model.Name(name) || !model.Clean(p) {
		return nil, os.ErrPermission
	}
	page, e := s.files.Page(r.Context(), "personal:"+name, p, q.Get("cursor"), 300)
	if e != nil {
		return nil, e
	}
	type directory struct {
		Name   string       `json:"name"`
		Path   string       `json:"path"`
		Dir    bool         `json:"dir"`
		Rights model.Access `json:"rights"`
	}
	dirs := make([]directory, 0, len(page.Items))
	for _, entry := range page.Items {
		if entry.Dir {
			dirs = append(dirs, directory{entry.Name, entry.Path, true, entry.Rights})
		}
	}
	if snap != s.store.Snapshot() {
		return nil, errors.New("用户权限已更新，请重新选择")
	}
	return map[string]any{"items": dirs, "next": page.Next, "current": directory{page.Current.Name, p, true, page.Current.Rights}}, nil
}
