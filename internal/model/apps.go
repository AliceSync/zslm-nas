package model

import (
	"errors"
	"slices"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type AppGrant struct {
	Private    string   `json:"private,omitempty"`
	RunAs      string   `json:"runAs,omitempty"`
	Every      int      `json:"every,omitempty"`
	Digest     string   `json:"digest"`
	Generation string   `json:"generation"`
	Users      []string `json:"users"`
	Groups     []string `json:"groups"`
	Source     string   `json:"source"`
	Read       bool     `json:"read"`
	Output     string   `json:"output"`
}

func (s *State) validateApps() error {
	if len(s.Apps) > 64 {
		return errors.New("应用授权过多")
	}
	for id, g := range s.Apps {
		if !slices.Contains([]string{"", "none", "read", "write"}, g.Private) || !gnapp.ID.MatchString(id) || !secure.Hex(g.Digest, 32) || !secure.Hex(g.Generation, 16) || len(g.Users) > 512 || len(g.Groups) > 128 || g.Read && g.Source == "" {
			return errors.New("应用授权无效")
		}
		if g.Source != "" && (!Clean(g.Source) || g.Source == "/") || g.Output != "" && (!Clean(g.Output) || g.Output == "/") {
			return errors.New("请选择卷内目录")
		}
		if g.RunAs != "" || g.Every != 0 {
			if g.RunAs == "" || !slices.Contains(g.Users, g.RunAs) || s.Users[g.RunAs].Disabled || s.Users[g.RunAs].Role != "member" || !slices.Contains([]int{15, 60, 360, 1440}, g.Every) {
				return errors.New("后台服务需指定已明确授权的普通用户和有效间隔")
			}
		}
		for i, name := range g.Users {
			if _, ok := s.Users[name]; !ok || slices.Index(g.Users, name) != i {
				return errors.New("有应用关联了不存在或重复的用户")
			}
		}
		for i, name := range g.Groups {
			if !slices.Contains(s.Groups, name) || slices.Index(g.Groups, name) != i {
				return errors.New("有应用关联了不存在或重复的组")
			}
		}
	}
	return nil
}
func (s *State) AppAllowed(user, id, digest string) bool {
	g, ok := s.Apps[id]
	a, found := s.Users[user]
	if !ok || !found || a.Disabled || g.Digest != digest {
		return false
	}
	if a.Role == "admin" || slices.Contains(g.Users, user) {
		return true
	}
	for _, group := range a.Groups {
		if slices.Contains(g.Groups, group) {
			return true
		}
	}
	return false
}
