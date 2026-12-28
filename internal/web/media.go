package web

import (
	"net/http"
	"os"

	"github.com/AliceSync/go-nas/internal/model"
)

func (s *Server) mediaAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin {
		return nil, os.ErrPermission
	}
	if r.Method == "GET" {
		return s.media.Status(), nil
	}
	var in struct {
		Password string            `json:"password"`
		Revision uint64            `json:"revision"`
		Share    *model.MediaGrant `json:"share"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.confirm(a, in.Password); e != nil {
		return nil, e
	}
	op, target := "停用 DLNA", ""
	if in.Share != nil {
		op = "设置 DLNA"
		target = in.Share.Root
	}
	e := s.media.Configure(in.Share, in.Revision)
	s.audit.record(a.User, ip(r), op, target, e == nil)
	return s.media.Status(), e
}
