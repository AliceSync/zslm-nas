package model

import (
	"errors"
	"maps"
	"path"
	"slices"
	"strings"
)

// FolderPolicy is NAS metadata. POSIX identities and the independent
// credentials used by SMB/NFS/WebDAV are never inferred from it.
type FolderPolicy struct {
	Owner string `json:"owner,omitempty"`
	// Stop inherited grants at this directory. Inherited denials always
	// travel down, even across a private namespace boundary.
	Isolated bool `json:"isolated,omitempty"`
}

type FolderInfo struct {
	Owner     string `json:"owner,omitempty"`
	OwnerPath string `json:"ownerPath,omitempty"`
	Boundary  string `json:"boundary,omitempty"`
	Private   string `json:"private,omitempty"`
	Home      string `json:"home,omitempty"`
}

func (s *State) Folder(p string) (info FolderInfo) {
	if !Clean(p) {
		return info
	}
	// System data must never inherit a broad pool-wide user grant. An
	// administrator may still grant a particular application directory.
	pool, sub, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if _, registered := s.PoolUsers[pool]; registered && (sub == "system" || strings.HasPrefix(sub, "system/")) {
		info.Boundary = "/" + pool + "/system"
	}
	info.Private = s.NamedFolder(p)
	if info.Private != "" {
		info.Boundary = info.Private
		if name := path.Base(info.Private); s.HasHome(strings.SplitN(info.Private, "/", 3)[1], name) {
			info.Home, info.Owner, info.OwnerPath = info.Private, name, info.Private
		}
	}
	if len(s.Folders) == 0 {
		return
	}
	for here := p; here != "/"; here = path.Dir(here) {
		rule := s.Folders[here]
		if info.Owner == "" && rule.Owner != "" {
			info.Owner = rule.Owner
			info.OwnerPath = here
		}
		if rule.Isolated {
			info.Boundary = here
			break
		}
		if here == info.Private || here == info.Boundary {
			break
		}
	}
	return
}

// Applicable returns the same filtered bits for policy review and I/O.
func (info FolderInfo) Applicable(r Rule, p string) Rule {
	if !Under(r.Path, p) {
		r.Allow, r.Deny = 0, 0
		return r
	}
	if (info.Boundary != "" && !Under(info.Boundary, r.Path)) || (r.SelfOnly && p != r.Path) {
		r.Allow = 0
	}
	return r
}

func (s *State) validateFolders() error {
	if len(s.Folders) > 4096 {
		return errors.New("目录归属或继承设置超过 4096 项")
	}
	for p, c := range s.Folders {
		if p == "/" || !Clean(p) || c == (FolderPolicy{}) {
			return errors.New("目录权限路径或设置无效")
		}
		if c.Owner != "" {
			if _, exists := s.Users[c.Owner]; !exists {
				return errors.New("目录所有者账户不存在")
			}
			if s.NamedFolder(p) != "" {
				return errors.New("同名个人目录及其子目录的归属由系统保护")
			}
		}
	}
	return nil
}

// WithFolder evaluates a complete replacement of direct entries at one
// directory. Never mutate a shared snapshot, or copy secrets into API data.
func (s *State) WithFolder(p string, policy FolderPolicy, direct []Rule) (*State, error) {
	if !Clean(p) || p == "/" || direct == nil || len(direct) > len(s.Users)+len(s.Groups)+1 {
		return nil, errors.New("请提供一个目录及完整的本级权限规则")
	}
	next := *s
	next.Folders = maps.Clone(s.Folders)
	if policy == (FolderPolicy{}) {
		delete(next.Folders, p)
	} else {
		if next.Folders == nil {
			next.Folders = make(map[string]FolderPolicy)
		}
		next.Folders[p] = policy
	}
	next.Rules = slices.DeleteFunc(slices.Clone(s.Rules), func(r Rule) bool { return r.Path == p })
	for _, r := range direct {
		if r.Path != "" && r.Path != p {
			return nil, errors.New("不能修改其他路径的权限")
		}
		r.Path = p
		next.Rules = append(next.Rules, r)
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	return &next, nil
}
