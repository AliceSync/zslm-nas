package web

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/AliceSync/go-nas/internal/model"
	"github.com/AliceSync/go-nas/internal/secure"
)

type publicUser struct {
	Downloads bool     `json:"downloads"`
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Groups    []string `json:"groups"`
	Disabled  bool     `json:"disabled"`
	MFA       bool     `json:"mfa"`
	DAV       bool     `json:"dav"`
}

func (s *Server) policyInfo() any {
	data := s.store.Snapshot()
	list := []publicUser{}
	for k, u := range data.Users {
		list = append(list, publicUser{u.Downloads, k, u.Role, u.Groups, u.Disabled, u.MFA != "", u.HasDAV(time.Now())})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return map[string]any{"users": list, "groups": data.Groups, "rules": data.Rules, "revision": data.Revision}
}
func (s *Server) policy(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if r.Method == http.MethodGet {
		return s.policyInfo(), nil
	}
	var in struct {
		Downloads   bool       `json:"downloads"`
		Action      string     `json:"action"`
		Name        string     `json:"name"`
		Role        string     `json:"role"`
		Groups      []string   `json:"groups"`
		Disabled    bool       `json:"disabled"`
		NewPassword string     `json:"newPassword"`
		Password    string     `json:"password"`
		Rule        model.Rule `json:"rule"`
		Revision    uint64     `json:"revision"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.confirm(a, in.Password); e != nil {
		return nil, e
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
		case "addGroup":
			d.Groups = append(d.Groups, in.Name)
		case "removeGroup":
			d.Groups = slices.DeleteFunc(d.Groups, func(v string) bool { return v == in.Name })
		case "addUser":
			if in.Name == "root" {
				return errors.New("root 为保留账户名")
			}
			if _, ok := d.Users[in.Name]; ok {
				return os.ErrExist
			}
			d.Users[in.Name] = model.Account{Role: in.Role, Downloads: in.Downloads && in.Role == "member", Disabled: in.Disabled, Groups: in.Groups, Password: pw, Revision: 1}
		case "revokeApps":
			u, ok := d.Users[in.Name]
			if !ok {
				return os.ErrNotExist
			}
			u.DAV = nil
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
			if s.managed && u.Role == "admin" && (in.Action == "updateUser" && (in.Disabled || in.Role != "admin") || in.Action == "resetPassword") {
				if _, er := s.osCall(r.Context(), "revoke", in.Name); er != nil {
					return er
				}
			}
			if in.Action == "updateUser" {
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
				u.Role = in.Role
				u.Downloads = in.Downloads && in.Role == "member"
				u.Disabled = in.Disabled
			} else if in.Action == "clearMFA" {
				u.MFA = ""
				u.Recovery = nil
				u.LastStep = 0
			} else {
				u.Password = pw
			}
			u.DAV = nil
			u.Revision++
			d.Users[in.Name] = u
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
	s.audit.record(a.User, ip(r), "权限 · "+in.Action, target, e == nil)
	if e != nil {
		return nil, e
	}
	if in.Action == "updateUser" || in.Action == "resetPassword" || in.Action == "clearMFA" {
		s.downloads.Revoke(in.Name)
	}
	s.sweep()
	return s.policyInfo(), nil
}

func (s *Server) access(r *http.Request) (any, error) {
	p := r.URL.Query().Get("path")
	who := r.URL.Query().Get("user")
	d := s.store.Snapshot()
	_, account := d.Users[who]
	id, plugin := strings.CutPrefix(who, "plugin:")
	if !model.Clean(p) || !account && (!plugin || !model.Plugin(id)) {
		return nil, os.ErrNotExist
	}
	decision := d.Explain(who, p)
	return struct {
		Path string `json:"path"`
		User string `json:"user"`
		model.Decision
	}{p, who, decision}, nil
}
