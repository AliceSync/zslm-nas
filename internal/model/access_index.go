package model

import (
	"slices"
	"strings"
	"sync"
)

// Build once, immediately before publishing a validated snapshot. An update
// starts from JSON and never shares indexes with its predecessor. A shallow
// copy made for previewing edits must also take the unindexed path.
type accessIndex struct {
	snapshot *State
	rules    map[string][]Rule
	homes    map[string][]string
	owned    map[string][]string
	sources  map[string]func() string
}

func (s *State) indexed() bool { return s.access != nil && s.access.snapshot == s }

func (s *State) indexAccess() {
	idx := &accessIndex{snapshot: s, rules: make(map[string][]Rule), homes: make(map[string][]string), owned: make(map[string][]string)}
	for _, r := range s.Rules {
		idx.rules[r.Path] = append(idx.rules[r.Path], r)
	}
	for pool, users := range s.PoolUsers {
		for _, user := range users {
			if _, ok := s.Users[user]; ok {
				idx.homes[user] = append(idx.homes[user], HomePath(pool, user))
			}
		}
	}
	for _, homes := range idx.homes {
		slices.Sort(homes)
	}
	for p, policy := range s.Folders {
		if policy.Owner != "" {
			idx.owned[policy.Owner] = append(idx.owned[policy.Owner], p)
		}
	}
	// A source string is an immutable, sorted list. Allocate one at most
	// per existing account and snapshot, and only for accounts using a tool.
	idx.sources = make(map[string]func() string, len(s.Users))
	for user := range s.Users {
		idx.sources[user] = sync.OnceValue(func() string {
			return strings.Join(s.collectToolRoots(user), "\n")
		})
	}
	s.access = idx
}
