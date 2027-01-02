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
	// Quota seeds new homes. A present zero in PoolQuotas explicitly removes
	// the limit for that pool without changing any other home.
	PoolQuotas  map[string]int64 `json:"poolQuotas,omitempty"`
	Quota       int64            `json:"quota,omitempty"`
	EmailOTP    bool             `json:"emailOTP,omitempty"`
	SeparateSSH bool             `json:"separateSSH,omitempty"`
	PendingSSH  bool             `json:"pendingSSH,omitempty"`
	Role        string           `json:"role"`
	Groups      []string         `json:"groups"`
	Disabled    bool             `json:"disabled"`
	Downloads   bool             `json:"downloads,omitempty"`
	Revision    uint64           `json:"revision"`
	Password    secure.Password  `json:"password"`
	SFTP        []SFTPDevice     `json:"sftp,omitempty"`

	MFA      string   `json:"mfa,omitempty"`
	LastStep int64    `json:"lastStep,omitempty"`
	Recovery []string `json:"recovery,omitempty"`
}

type Rule struct {
	Subject  string `json:"subject"` // "user:alice", "group:family" or "*"
	Path     string `json:"path"`
	Allow    Access `json:"allow"`
	Deny     Access `json:"deny"`
	SelfOnly bool   `json:"selfOnly,omitempty"` // principal grants apply here only, deny bits always propagate
}

type State struct {
	access      *accessIndex
	Instances   map[string]Instance     `json:"instances,omitempty"`
	Shares      []Share                 `json:"shares,omitempty"`
	PoolIDs     map[string]string       `json:"poolIds,omitempty"`
	PoolUsers   map[string][]string     `json:"poolUsers,omitempty"`
	HomePool    string                  `json:"homePool,omitempty"`
	SystemName  string                  `json:"systemName,omitempty"`
	SFTPEnabled bool                    `json:"sftpEnabled,omitempty"`
	Media       *MediaGrant             `json:"media,omitempty"`
	Apps        map[string]AppGrant     `json:"apps,omitempty"`
	Schema      int                     `json:"schema"`
	Revision    uint64                  `json:"revision"`
	Users       map[string]Account      `json:"users"`
	Groups      []string                `json:"groups"`
	Folders     map[string]FolderPolicy `json:"folders,omitempty"`
	Rules       []Rule                  `json:"rules"`
	Tools       map[string]ToolPlan     `json:"tools"`
}

type Store struct {
	missingPreference bool
	file              string
	mu                sync.Mutex
	state             atomic.Pointer[State]
	changed           chan struct{}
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
		data = State{Schema: 1, Users: map[string]Account{}, Tools: map[string]ToolPlan{}, Groups: []string{}, Rules: []Rule{}}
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
	// A preferred destination is not an authority. Losing its registration
	// must not disable login or silently claim a folder from an imported disk.
	if data.HomePool != "" && Name(data.HomePool) {
		if _, ok := data.PoolUsers[data.HomePool]; !ok {
			data.HomePool = ""
			s.missingPreference = true
		}
	}
	if err := data.Validate(); err != nil {
		return nil, err
	}
	if len(data.Users) > 0 && !enrolled {
		if err = s.markEnrolled(); err != nil {
			return nil, err
		}
	}
	data.indexAccess()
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

func (s *Store) MissingPreference() bool { return s.missingPreference }

func (s *Store) Snapshot() *State { return s.state.Load() }

// Changed is closed on the first committed policy change after this snapshot.
// A caller which raced an update receives an already-closed channel.
func (s *Store) Changed(snapshot *State) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Snapshot() != snapshot {
		stale := make(chan struct{})
		close(stale)
		return stale
	}
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	return s.changed
}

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
	for id, g := range next.Instances {
		a, ok := next.Users[g.User]
		if !ok || g.App == TaskService && a.Role != "admin" {
			delete(next.Instances, id)
		}
	}
	if err = next.Validate(); err != nil {
		return err
	}
	// All indexed inputs (ACL, homes, folder ownership) are now final.
	// Reconciliation only rotates plan identities and cancels empty plans.
	next.indexAccess()
	if err = next.reconcileTools(s.Snapshot()); err != nil {
		return err
	}
	if err = next.validateTools(); err != nil {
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
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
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
	if err := s.validateHomes(); err != nil {
		return err
	}
	if s.HomePool != "" && !Name(s.HomePool) {
		return errors.New("默认存储池名称无效")
	}
	if s.SystemName != "" && !ValidSystemName(s.SystemName) {
		return errors.New("系统名称可含 1 至 24 个文字、数字、空格、点、短横线或下划线，须包含文字或数字")
	}
	if s.Schema != 1 || s.Users == nil || s.Tools == nil {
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
		for pool, limit := range u.PoolQuotas {
			if !s.HasHome(pool, k) || limit < 0 || limit > MaxQuota {
				return errors.New("请选择该用户已登记的个人目录，并设置有效的分池容量上限")
			}
		}
		if u.Quota < 0 || u.Quota > MaxQuota {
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
	if err := s.validateFolders(); err != nil {
		return err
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
		if r.Subject != "*" && !(kind == "user" && user || kind == "group" && groups[n]) {
			return errors.New("请指定已有用户、用户组或所有用户")
		}
	}
	if err := s.validateTools(); err != nil {
		return err
	}
	if e := s.validateMedia(); e != nil {
		return e
	}
	if err := s.validateInstances(); err != nil {
		return err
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
	if id, ok := strings.CutPrefix(who, "app:"); ok {
		return s.instanceRights(id, p)
	}
	if id, shared := strings.CutPrefix(who, "export:"); shared {
		return s.exportRights(id, p)
	}
	who, personal := strings.CutPrefix(who, "personal:")
	if personal && !Name(who) {
		return 0
	}
	if key, isTool := strings.CutPrefix(who, "tool:"); isTool {
		return s.toolRights(key, p, why)
	}
	u, ok := s.Users[who]
	var allow, deny Access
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
	if grant := s.homeAccess(who, p); grant != 0 {
		allow |= grant
		if why != nil && grant == All {
			why.Scope = "home"
		}
	}
	folder := s.Folder(p)
	if folder.Owner == who && folder.Home == "" {
		allow = All
		if why != nil {
			why.Scope = "owner"
		}
	}
	apply := func(rule Rule) {
		r := folder.Applicable(rule, p)
		if r.Allow|r.Deny == 0 {
			return
		}
		if r.Subject == "*" || r.Subject == "user:"+who || strings.HasPrefix(r.Subject, "group:") && slices.Contains(u.Groups, r.Subject[6:]) {
			if why != nil {
				why.Matches = append(why.Matches, r)
			}
			allow |= r.Allow
			deny |= r.Deny
		}
	}
	// Explanations keep policy order. Regular I/O only needs the union of
	// grants and denials at the target and its exact ancestor components.
	if why == nil && s.indexed() && len(s.Rules) > 16 {
		for dir := p; ; dir = path.Dir(dir) {
			for _, rule := range s.access.rules[dir] {
				apply(rule)
			}
			if dir == "/" {
				break
			}
		}
	} else {
		for _, rule := range s.Rules {
			apply(rule)
		}
	}
	if why != nil {
		why.Granted = allow
		why.Denied = deny
	}
	if s.ManagedPath(p) && (path.Dir(p) == "/" || p == "/"+strings.Split(p, "/")[1]+"/user") {
		allow &= Browse | Read
	}
	return allow &^ deny
}

func (s *State) Can(who, p string, need Access) bool {
	if need == 0 || !Clean(p) || s.Rights(who, p)&need != need {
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
	if strings.HasPrefix(who, "app:") {
		return true
	}
	if strings.HasPrefix(who, "tool:") {
		// toolRights already checks scope and every parent up to /
		// through the owner's personal view. Do not repeat that walk at
		// each depth for every member of a large scan.
		return true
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
func (s *State) Pinned(p string) bool { return s.ManagedPath(p) || s.Referenced(p) }

func (s *State) Referenced(p string) bool {
	for _, g := range s.Instances {
		if g.Enabled {
			for _, d := range g.Directories {
				if Under(p, d.Path) {
					return true
				}
			}
		}
	}
	for dir := range s.Folders {
		if Under(p, dir) {
			return true
		}
	}
	if s.ShareUnder(p) {
		return true
	}
	if p == "/" {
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
	return false
}
