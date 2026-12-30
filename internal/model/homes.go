package model

import "strings"

// Keep byte counts exactly representable in browser clients.
const MaxQuota = 1<<53 - 1

// Home is a managed namespace entry, not an OS login directory.
func (s *State) Home(name string) string {
	name = strings.TrimPrefix(name, "personal:")
	if s.HomePool == "" {
		return ""
	}
	if _, ok := s.Users[name]; !ok {
		return ""
	}
	return "/" + s.HomePool + "/" + name
}

// A directory's capacity belongs to its owner, irrespective of who wrote it.
func (s *State) Capacity(p string) (string, int64) {
	if s.HomePool != "" {
		if rel, ok := strings.CutPrefix(p, "/"+s.HomePool+"/"); ok {
			name, _, _ := strings.Cut(rel, "/")
			if u, ok := s.Users[name]; ok {
				return s.Home(name), u.Quota
			}
		}
	}
	return "", 0
}

// A previous home must stay private after changing pools. Apply the same
// boundary to top-level user names on imported or reattached volumes.
// Only the current pool gets automatic access and quota accounting.
func (s *State) NamedFolder(p string) string {
	if s.HomePool == "" {
		return ""
	}
	pool, rel, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rel, "/")
	if _, ok := s.Users[name]; !ok {
		return ""
	}
	return "/" + pool + "/" + name
}
