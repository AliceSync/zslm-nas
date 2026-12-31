package web

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

type folderDraft struct {
	Action   string              `json:"action"`
	Path     string              `json:"path"`
	ETag     string              `json:"etag"`
	Revision uint64              `json:"revision"`
	User     string              `json:"user"`
	Policy   *model.FolderPolicy `json:"policy"`
	Rules    []model.Rule        `json:"rules"`
}
type folderUser struct {
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	Disabled bool     `json:"disabled"`
	Groups   []string `json:"groups"`
}

// folderDetails always explains the subject's personal view. The full
// administrative view bypasses file rules and is never used for preview.
func folderDetails(d *model.State, p, tag, who string) (any, error) {
	info := d.Folder(p)
	if _, exists := d.Users[who]; !exists {
		return nil, os.ErrNotExist
	}
	direct := []model.Rule{}
	inherited := []model.Rule{}
	for _, r := range d.Rules {
		if r.Path == p {
			direct = append(direct, r)
		} else if model.Under(r.Path, p) {
			applied := info.Applicable(r, p)
			if applied.Allow|applied.Deny != 0 {
				inherited = append(inherited, applied)
			}
		}
	}
	sort.SliceStable(inherited, func(i, j int) bool { return len(inherited[i].Path) > len(inherited[j].Path) })
	users := make([]folderUser, 0, len(d.Users))
	for name, u := range d.Users {
		users = append(users, folderUser{name, u.Role, u.Disabled, u.Groups})
	}
	slices.SortFunc(users, func(a, b folderUser) int { return strings.Compare(a.Name, b.Name) })
	return map[string]any{"path": p, "etag": tag, "revision": d.Revision, "folder": info, "policy": d.Folders[p],
		"rules": direct, "inherited": inherited, "users": users, "groups": d.Groups, "user": who,
		"decision": d.Explain("personal:"+who, p)}, nil
}
func (s *Server) folderAccess(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	// Directory rules belong to the same administrator policy as /api/policy.
	// A relayed session is independently authenticated and bound to its lease.
	if !a.Admin {
		return nil, os.ErrPermission
	}
	q := r.URL.Query()
	in := folderDraft{Path: q.Get("path"), User: q.Get("user")}
	write := r.Method == http.MethodPost
	if write {
		if err := input(w, r, &in); err != nil {
			return nil, err
		}
		if (in.Action != "preview" && in.Action != "save") || in.Policy == nil || in.Rules == nil {
			return nil, os.ErrInvalid
		}
	}
	if in.Path == "/" || !model.Clean(in.Path) {
		return nil, vault.ErrPath
	}
	if err := s.alive(a); err != nil {
		return nil, err
	}
	if write && in.Action == "save" {
		s.systemMu.Lock()
		defer s.systemMu.Unlock()
		if _, ok := s.valid(a.ID, false); !ok {
			return nil, errExpired
		}
	}
	before := s.store.Snapshot()
	item, err := s.files.Stat(a.User, in.Path)
	if err != nil {
		return nil, err
	}
	if !item.Dir {
		return nil, errors.New("仅目录可以设置目录权限")
	}
	if in.User == "" {
		in.User = before.Folder(in.Path).Owner
	}
	if in.User == "" {
		in.User = a.User
	}
	if _, exists := before.Users[in.User]; !exists {
		return nil, os.ErrNotExist
	}
	if !write {
		return folderDetails(before, in.Path, item.ETag, in.User)
	}
	if before.Revision != in.Revision || item.ETag != in.ETag {
		return nil, vault.ErrChanged
	}
	draft, err := before.WithFolder(in.Path, *in.Policy, in.Rules)
	if err != nil {
		return nil, err
	}
	if in.Action == "preview" {
		return folderDetails(draft, in.Path, item.ETag, in.User)
	}
	err = s.files.DirectoryPolicy(a.User, in.Path, in.ETag, in.Revision, func(d *model.State) error {
		if u := d.Users[a.User]; u.Disabled || u.Role != "admin" || u.Revision != a.Revision {
			return os.ErrPermission
		}
		d.Folders, d.Rules = draft.Folders, draft.Rules
		return nil
	})
	s.audit.result(a.User, ip(r), "权限 · 目录权限", in.Path, err)
	if err != nil {
		return nil, err
	}
	s.afterPolicy()
	return folderDetails(s.store.Snapshot(), in.Path, item.ETag, in.User)
}
