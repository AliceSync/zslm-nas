package web

import (
	"net/http"
	"os"

	"github.com/AliceSync/zslm-nas/internal/loginguard"
)

func (s *Server) loginProtection(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin || a.Scope != "" || remoteLease(r) != nil {
		return nil, os.ErrPermission
	}
	src := ip(r)
	if r.Method == "GET" {
		return s.guard.State(src), nil
	}
	var in struct {
		Action   string            `json:"action"`
		Revision uint64            `json:"revision"`
		Policy   loginguard.Policy `json:"policy"`
		Source   string            `json:"source"`
	}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	s.systemMu.Lock()
	defer s.systemMu.Unlock()
	if err := s.alive(a); err != nil {
		return nil, err
	}
	switch in.Action {
	case "configure":
		state, err := s.guard.Configure(src, in.Policy, in.Revision)
		s.audit.record(a.User, src, "修改登录防护", "", err == nil)
		return state, err
	case "unblock":
		state, err := s.guard.Unblock(src, in.Source)
		if err == nil {
			s.auth.reset("login:" + in.Source)
			s.auth.reset("challenge:" + in.Source)
		}
		s.audit.record(a.User, src, "解除登录封禁", in.Source, err == nil)
		return state, err
	}
	return nil, os.ErrInvalid
}
