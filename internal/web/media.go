package web

import (
	"net/http"
	"os"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func (s *Server) mediaAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin || a.Scope != "" || remoteLease(r) != nil {
		return nil, os.ErrPermission
	}
	if r.Method == "GET" {
		return s.media.Status(), nil
	}
	var in struct {
		Revision uint64            `json:"revision"`
		Share    *model.MediaGrant `json:"share"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	op, target := "停用 DLNA", ""
	if in.Share != nil {
		op = "设置 DLNA"
		target = in.Share.Root
	}
	e := s.media.Configure(in.Share, in.Revision)
	s.audit.result(a.User, ip(r), op, target, e)
	return s.media.Status(), e
}
