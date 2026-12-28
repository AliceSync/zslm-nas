package model

import "path"

// Decision is an administrator-only explanation using the same resolution
// function as all file operations. Pinned is an additional mutation guard.
type Decision struct {
	Role          string `json:"role"`
	Disabled      bool   `json:"disabled"`
	Scope         string `json:"scope,omitempty"`
	Root          string `json:"root,omitempty"`
	MissingBrowse string `json:"missingBrowse,omitempty"`
	Granted       Access `json:"granted"`
	Denied        Access `json:"denied"`
	Effective     Access `json:"effective"`
	Matches       []Rule `json:"matches"`
	Pinned        bool   `json:"pinned"`
}

func (s *State) Explain(who, p string) Decision {
	out := Decision{Pinned: s.Pinned(p), Matches: []Rule{}}
	rights := s.resolve(who, p, &out)
	if out.Disabled || out.Root == "" || !Under(out.Root, p) {
		return out
	}
	// Report the first inaccessible component starting from the access root.
	for here := p; ; here = path.Dir(here) {
		if s.Rights(who, here)&Browse == 0 {
			out.MissingBrowse = here
		}
		if here == out.Root {
			break
		}
	}
	if out.MissingBrowse == "" {
		out.Effective = rights
	}
	return out
}
