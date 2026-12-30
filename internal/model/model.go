// Package model holds versioned, immutable snapshots of the NAS policy.
// Callers must not mutate data returned by Snapshot.
package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Account struct {
	Quota       int64           `json:"quota,omitempty"`
	EmailOTP    bool            `json:"emailOTP,omitempty"`
	SeparateSSH bool            `json:"separateSSH,omitempty"`
	PendingSSH  bool            `json:"pendingSSH,omitempty"`
	Role        string          `json:"role"`
	Groups      []string        `json:"groups"`
	Disabled    bool            `json:"disabled"`
	Downloads   bool            `json:"downloads,omitempty"`
	Revision    uint64          `json:"revision"`
	Password    secure.Password `json:"password"`
	SFTP        []SFTPDevice    `json:"sftp,omitempty"`

	MFA      string   `json:"mfa,omitempty"`
	LastStep int64    `json:"lastStep,omitempty"`
	Recovery []string `json:"recovery,omitempty"`
}

type Rule struct {
	Subject  string `json:"subject"` // "user:alice", "group:family", "plugin:index" or "*"
	Path     string `json:"path"`
	Allow    Access `json:"allow"`
	Deny     Access `json:"deny"`
	SelfOnly bool   `json:"selfOnly,omitempty"` // principal grants apply here only, deny bits always propagate
}

type Grant struct {
	Source     string `json:"source"`
	Output     string `json:"output"`
	Interval   int    `json:"interval"` // minutes, 0 means one run per trigger
	Enabled    bool   `json:"enabled"`
	Generation string `json:"generation"`
}

type State struct {
	Shares      []Share             `json:"shares,omitempty"`
	HomePool    string              `json:"homePool,omitempty"`
	SystemName  string              `json:"systemName,omitempty"`
	SFTPEnabled bool                `json:"sftpEnabled,omitempty"`
	Media       *MediaGrant         `json:"media,omitempty"`
	Apps        map[string]AppGrant `json:"apps,omitempty"`
	Schema      int                 `json:"schema"`
	Revision    uint64              `json:"revision"`
	Users       map[string]Account  `json:"users"`
	Groups      []string            `json:"groups"`
	Rules       []Rule              `json:"rules"`
	Plugins     map[string]Grant    `json:"plugins"`
}

type Store struct {
	file  string
	mu    sync.Mutex
	state atomic.Pointer[State]
}

func Open(file string) (*Store, error) {
	s := &Store{file: file}
	var data State
	enrolled, err := s.enrolled()
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(file)
	if err == nil && (!st.Mode().IsRegular() || st.Mode().Perm() != 0600) {
		return nil, errState
	}
	if errors.Is(err, os.ErrNotExist) {
		if enrolled {
			return nil, errState
		}
		data = State{Schema: 1, Users: map[string]Account{}, Plugins: map[string]Grant{}, Groups: []string{}, Rules: []Rule{}}
		if err = secure.Save(file, data); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if err = secure.Load(file, &data); err != nil {
		return nil, err
	}
	if enrolled && len(data.Users) == 0 {
		return nil, errState
	}
	if err := data.Validate(); err != nil {
		return nil, err
	}
	if len(data.Users) > 0 && !enrolled {
		if err = s.markEnrolled(); err != nil {
			return nil, err
		}
	}
	s.state.Store(&data)
	return s, nil
}

// ErrClaimed is returned to a later setup submission, including a stale process.
var ErrClaimed = errors.New("设备已有管理员，请刷新页面后登录")

var errState = errors.New("账户策略文件缺失或状态异常，请停止服务并从可信备份恢复")

// Initialization must not silently reopen after a policy is lost. The marker
// lives beside the state, so it protects against partial loss, not wholesale
// replacement or destruction of the entire directory.
func (s *Store) enrolled() (bool, error) {
	info, e := os.Lstat(s.file + ".initialized")
	if errors.Is(e, os.ErrNotExist) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return false, errState
	}
	return true, nil
}
func (s *Store) markEnrolled() error {
	err := secure.CreateOnce(s.file+".initialized", []byte("initialized\n"))
	if errors.Is(err, os.ErrExist) {
		return ErrClaimed
	}
	return err
}

func (s *Store) Snapshot() *State { return s.state.Load() }

func (s *Store) Update(update func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(s.Snapshot())
	if err != nil {
		return err
	}
	var next State
	if err = json.Unmarshal(b, &next); err != nil {
		return err
	}
	if err = update(&next); err != nil {
		return err
	}
	if err = next.Validate(); err != nil {
		return err
	}
	if len(s.Snapshot().Users) > 0 && len(next.Users) == 0 {
		return errState
	}
	if len(s.Snapshot().Users) == 0 && len(next.Users) > 0 {
		if err := s.markEnrolled(); err != nil {
			return err
		}
	}
	next.Revision++
	if err = secure.Save(s.file, &next); err != nil {
		return err
	}
	s.state.Store(&next)
	return nil
}

var name = regexp.MustCompile("^[a-z][a-z0-9_-]{0,30}$")

func Name(s string) bool { return name.MatchString(s) }

func Clean(p string) bool {
	if p == "/" {
		return true
	}
	if len(p) < 2 || len(p) > 2048 || p[0] != '/' || path.Clean(p) != p || !utf8.ValidString(p) || strings.Contains(p, `\`) {
		return false
	}
	parts := strings.Split(p[1:], "/")
	if !Name(parts[0]) || len(parts) > 65 {
		return false
	}
	for _, part := range parts {
		if len(part) > 240 || strings.HasPrefix(part, ".zslmnas-") || strings.TrimSpace(part) == "" {
			return false
		}
		for _, r := range part {
			if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
				return false
			}
		}
	}
	return true
}

// Under compares path components rather than string prefixes.
func Under(root, p string) bool { return root == "/" || p == root || strings.HasPrefix(p, root+"/") }

func Plugin(id string) bool { return id == "index" || id == "dedup" || id == "verify" }

// CanDownload is independent of the ability to read a file from the NAS.
// It allows an outbound request, still subject to the destination ACL.
func (u Account) CanDownload() bool {
	return !u.Disabled && (u.Role == "admin" || u.Role == "member" && u.Downloads)
}

func validAccount(u Account) bool {
	if (u.PendingSSH || u.SeparateSSH) && u.Role != "admin" || u.PendingSSH && u.SeparateSSH {
		return false
	}
	if u.Downloads && u.Role != "member" {
		return false
	}
	if u.Revision == 0 || !u.Password.Valid() || !validSFTP(u.SFTP) {
		return false
	}
	if u.EmailOTP && (u.MFA != "" || u.LastStep != 0) {
		return false
	}
	if u.MFA == "" && !u.EmailOTP {
		return u.LastStep == 0 && len(u.Recovery) == 0
	}
	if !u.EmailOTP && (!secure.ValidSecret(u.MFA) || u.LastStep <= 0) || len(u.Recovery) > 8 {
		return false
	}
	for i, hash := range u.Recovery {
		if !secure.Hex(hash, 32) || slices.Index(u.Recovery, hash) != i {
			return false
		}
	}
	return true
}

func (s *State) DeviceName() string {
	if s != nil && s.SystemName != "" {
		return s.SystemName
	}
	return "作死Nas"
}
func ValidSystemName(name string) bool {
	if !utf8.ValidString(name) || strings.TrimSpace(name) != name || name == "" || utf8.RuneCountInString(name) > 24 || len(name) > 72 {
		return false
	}
	hasName := false
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			hasName = true
		} else if !strings.ContainsRune(" ._-", r) {
			return false
		}
	}
	return hasName
}

// Validate checks the complete candidate policy before it is published.
func (s *State) Validate() error {
	if e := ValidateShares(s.Shares); e != nil {
		return e
	}
	if s.HomePool != "" && !Name(s.HomePool) {
		return errors.New("默认存储池名称无效")
	}
	if s.SystemName != "" && !ValidSystemName(s.SystemName) {
		return errors.New("系统名称可含 1 至 24 个文字、数字、空格、点、短横线或下划线，须包含文字或数字")
	}
	if s.Schema != 1 || s.Users == nil || s.Plugins == nil {
		return errors.New("策略文件版本或结构错误")
	}
	if len(s.Users) > 512 || len(s.Groups) > 128 || len(s.Rules) > 4096 {
		return errors.New("策略条目超出限制")
	}
	groups := make(map[string]bool)
	for _, g := range s.Groups {
		if !Name(g) || groups[g] {
			return errors.New("无效或重复的组名")
		}
		groups[g] = true
	}
	admin := false
	keys := map[string]bool{}
	for k, u := range s.Users {
		for _, v := range u.SFTP {
			if keys[v.Hash] {
				return errors.New("此公钥已登记，请先撤销旧授权")
			}
			keys[v.Hash] = true
		}
		if u.Quota < 0 || u.Quota > MaxQuota || u.Quota > 0 && s.HomePool == "" {
			return errors.New("个人目录容量上限无效")
		}
		if !Name(k) || (u.Role != "admin" && u.Role != "member") || !validAccount(u) {
			return fmt.Errorf("无效账户 %q", k)
		}
		if u.Role == "admin" && !u.Disabled {
			admin = true
		}
		if len(u.Groups) > 128 {
			return errors.New("所属组过多")
		}
		for i, g := range u.Groups {
			if !groups[g] || slices.Index(u.Groups, g) != i {
				return errors.New("用户组不存在")
			}
		}
	}
	if len(s.Users) > 0 && !admin {
		return errors.New("至少要保留一个可用管理员")
	}
	seenRules := map[[2]string]bool{}
	for _, r := range s.Rules {
		key := [2]string{r.Subject, r.Path}
		if seenRules[key] {
			return errors.New("重复的权限规则")
		}
		seenRules[key] = true
		if (r.Allow|r.Deny) > All || r.Allow&r.Deny != 0 || r.Allow|r.Deny == 0 || r.SelfOnly && r.Allow == 0 || !Clean(r.Path) {
			return errors.New("权限规则无效或互相冲突")
		}
		kind, n, _ := strings.Cut(r.Subject, ":")
		_, user := s.Users[n]
		if r.Subject != "*" && !(kind == "user" && user || kind == "group" && groups[n] || kind == "plugin" && Plugin(n) && r.Allow == 0) {
			return errors.New("授权主体不存在，插件规则仅允许拒绝")
		}
	}
	for id, g := range s.Plugins {
		if !Plugin(id) || !Clean(g.Source) || g.Source == "/" || g.Output != "" && (!Clean(g.Output) || g.Output == "/" || Under(g.Source, g.Output) || Under(g.Output, g.Source)) || g.Interval != 0 && (g.Interval < 5 || g.Interval > 10080) || !secure.Hex(g.Generation, 16) {
			return errors.New("插件授权无效，输入和报告目录必须分开，周期为 0 或 5 至 10080 分钟")
		}
	}
	if e := s.validateMedia(); e != nil {
		return e
	}
	return s.validateApps()
}

type Access uint8

const (
	Browse Access = 1 << iota
	Read
	Create
	Write
	Delete
	All = Browse | Read | Create | Write | Delete
)

// Administrators always retain a recovery path. Everyone else starts with
// zero rights. Explicit denies survive inheritance, group union and nesting.
func (s *State) Rights(who, p string) Access { return s.resolve(who, p, nil) }

func (s *State) resolve(who, p string, why *Decision) Access {
	if !Clean(p) {
		return 0
	}
	if id, shared := strings.CutPrefix(who, "export:"); shared {
		return s.exportRights(id, p)
	}
	who, personal := strings.CutPrefix(who, "personal:")
	if personal && !Name(who) {
		return 0
	}
	u, ok := s.Users[who]
	plugin := strings.HasPrefix(who, "plugin:")
	var allow, deny Access
	if plugin {
		id := strings.TrimPrefix(who, "plugin:")
		g := s.Plugins[id]
		if why != nil {
			why.Role = "plugin"
			why.Disabled = !g.Enabled
			why.Scope = "outside"
		}
		if !g.Enabled {
			return 0
		}
		if Under(g.Source, p) {
			if why != nil {
				why.Scope = "source"
				why.Root = g.Source
			}
			allow = Browse
			if id != "index" {
				allow |= Read
			}
		}
		if g.Output != "" && (p == g.Output || path.Dir(p) == g.Output) {
			if why != nil {
				why.Scope = "output"
				why.Root = g.Output
			}
			allow = Browse | Create
		}
	} else {
		if why != nil {
			why.Role = u.Role
			why.Disabled = !ok || u.Disabled
			why.Root = "/"
		}
		if !ok || u.Disabled {
			return 0
		}
		if u.Role == "admin" && !personal {
			if why != nil {
				why.Granted = All
			}
			return All
		}
		if p == "/" {
			allow = Browse
		}
		if home := s.Home(who); home != "" {
			if p == path.Dir(home) {
				allow |= Browse
			}
			if Under(home, p) {
				allow = All
				if why != nil {
					why.Scope = "home"
				}
			}
		}
	}
	// A pool-wide allow must not make newly created personal folders
	// public. Grant a group directly on a home or one of its descendants.
	private := s.NamedFolder(p)
	for _, r := range s.Rules {
		if !plugin && private != "" && !Under(private, r.Path) {
			r.Allow = 0
			if r.Deny == 0 {
				continue
			}
		}
		if !Under(r.Path, p) {
			continue
		}
		if r.SelfOnly && p != r.Path {
			// Keep inherited denials. Do not display an out-of-scope allow
			// as a match when explaining the effective permissions.
			r.Allow = 0
			if r.Deny == 0 {
				continue
			}
		}
		if r.Subject == "*" || plugin && r.Subject == who || !plugin && (r.Subject == "user:"+who || strings.HasPrefix(r.Subject, "group:") && slices.Contains(u.Groups, r.Subject[6:])) {
			if why != nil {
				why.Matches = append(why.Matches, r)
			}
			if !plugin {
				allow |= r.Allow
			}
			deny |= r.Deny
		}
	}
	if why != nil {
		why.Granted = allow
		why.Denied = deny
	}
	return allow &^ deny
}

func (s *State) Can(who, p string, need Access) bool {
	if !Clean(p) || s.Rights(who, p)&need != need {
		return false
	}
	root := "/"
	if id, shared := strings.CutPrefix(who, "export:"); shared {
		g, ok := s.Shared(id)
		if !ok || !Under(g.Root, p) {
			return false
		}
		root = g.Root
	}
	if strings.HasPrefix(who, "plugin:") {
		g := s.Plugins[who[7:]]
		root = g.Source
		if g.Output != "" && Under(g.Output, p) {
			root = g.Output
		}
		if !Under(root, p) {
			return false
		}
	}
	for p != root {
		p = path.Dir(p)
		if s.Rights(who, p)&Browse == 0 {
			return false
		}
	}
	return true
}

// Block namespace changes that would strand rules or redirect a grant.
func (s *State) Pinned(p string) bool {
	if s.ShareUnder(p) {
		return true
	}
	if s.HomePool != "" && (p == "/" || p == "/"+s.HomePool || s.Home(path.Base(p)) == p) {
		return true
	}
	if s.Media != nil && Under(p, s.Media.Root) {
		return true
	}
	for _, g := range s.Apps {
		if g.Source != "" && Under(p, g.Source) || g.Output != "" && Under(p, g.Output) {
			return true
		}
	}
	if s.deviceRootUnder(p, time.Now()) {
		return true
	}
	for _, r := range s.Rules {
		if Under(p, r.Path) {
			return true
		}
	}
	for _, g := range s.Plugins {
		if Under(p, g.Source) || g.Output != "" && Under(p, g.Output) {
			return true
		}
	}
	return false
}
