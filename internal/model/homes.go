package model

import (
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const MaxQuota = 1<<53 - 1

// A login ID is immutable. Only a directory actually provisioned by the vault
// belongs to it. Names found on imported media are never evidence of ownership.
func HomePath(pool, name string) string { return "/" + pool + "/user/" + name }
func (s *State) HasHome(pool, name string) bool {
	_, ok := s.Users[name]
	if !ok {
		return false
	}
	if s.indexed() {
		_, found := slices.BinarySearch(s.PoolUsers[pool], name)
		return found
	}
	return slices.Contains(s.PoolUsers[pool], name)
}
func (s *State) Homes(name string) []string {
	name = strings.TrimPrefix(name, "personal:")
	if s.indexed() {
		return append([]string{}, s.access.homes[name]...)
	}
	out := []string{}
	for pool := range s.PoolUsers {
		if s.HasHome(pool, name) {
			out = append(out, HomePath(pool, name))
		}
	}
	slices.Sort(out)
	return out
}
func (s *State) Home(name string) string {
	name = strings.TrimPrefix(name, "personal:")
	if s.HasHome(s.HomePool, name) {
		return HomePath(s.HomePool, name)
	}
	if homes := s.Homes(name); len(homes) > 0 {
		return homes[0]
	}
	return ""
}
func (s *State) validateHomes() error {
	if len(s.PoolUsers) > 256 {
		return errors.New("存储池数量超过上限")
	}
	if s.HomePool != "" {
		if _, ok := s.PoolUsers[s.HomePool]; !ok {
			return errors.New("请选择已登记的存储池")
		}
	}
	for pool, id := range s.PoolIDs {
		if _, ok := s.PoolUsers[pool]; !ok || !secure.Hex(id, 32) {
			return errors.New("个人目录的存储池身份无效")
		}
	}
	for pool, users := range s.PoolUsers {
		if !Name(pool) || len(users) > len(s.Users) {
			return errors.New("个人目录登记无效")
		}
		for i, name := range users {
			if _, ok := s.Users[name]; !ok || i > 0 && users[i-1] >= name {
				return errors.New("存储池账户登记无效")
			}
		}
	}
	return nil
}

func (u Account) Limit(pool string) int64 {
	if limit, ok := u.PoolQuotas[pool]; ok {
		return limit
	}
	return u.Quota
}

func (s *State) Limits(name string) map[string]int64 {
	out := make(map[string]int64)
	for pool := range s.PoolUsers {
		if s.HasHome(pool, name) {
			out[pool] = s.Users[name].Limit(pool)
		}
	}
	return out
}

// Keep one independently enforced allowance per pool, including its trash.
func (s *State) Capacity(p string) (string, int64) {
	home := s.NamedFolder(p)
	if home != "" && s.HasHome(strings.SplitN(home, "/", 3)[1], path.Base(home)) {
		return home, s.Users[path.Base(home)].Limit(strings.SplitN(home, "/", 3)[1])
	}
	return "", 0
}
func (s *State) NamedFolder(p string) string {
	pool, rel, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/user/")
	if !ok || strings.Contains(pool, "/") {
		return ""
	}
	name, _, _ := strings.Cut(rel, "/")
	if name == "" {
		return ""
	}
	return HomePath(pool, name)
}

func (s *State) ManagedPath(p string) bool {
	pool, sub, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if _, ok := s.PoolUsers[pool]; !ok {
		return false
	}
	if sub == "" || sub == "user" || sub == "system" {
		return true
	}
	name, ok := strings.CutPrefix(sub, "user/")
	return ok && s.HasHome(pool, name)
}

// A container may be traversed without transferring rights into another
// user's home. Prevent inherited writes into the account directory itself.
func (s *State) homeAccess(who, p string) Access {
	pool, sub, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !s.HasHome(pool, who) {
		return 0
	}
	if sub == "" || sub == "user" {
		return Browse
	}
	if Under(HomePath(pool, who), p) {
		return All
	}
	return 0
}
