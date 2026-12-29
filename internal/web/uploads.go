package web

import (
	"net/http"
	"os"
	"strconv"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func (s *Server) uploadAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	q := r.URL.Query()
	switch r.Method {
	case http.MethodGet:
		if id := q.Get("id"); id != "" {
			return s.uploads.Get(a.ID, id)
		}
		return s.uploads.List(a.ID), nil
	case http.MethodPost:
		var in struct {
			Action string `json:"action"`
			ID     string `json:"id"`
			Path   string `json:"path"`
			Size   int64  `json:"size"`
		}
		if e := input(w, r, &in); e != nil {
			return nil, e
		}
		switch in.Action {
		case "begin":
			if !model.Clean(in.Path) {
				return nil, vault.ErrPath
			}
			p, e := s.uploads.Begin(a.ID, a.User, in.Path, in.Size)
			s.audit.record(a.User, ip(r), "分块上传", in.Path, e == nil)
			return p, e
		case "cancel":
			p, e := s.uploads.Cancel(a.ID, in.ID)
			s.audit.record(a.User, ip(r), "取消分块上传", p, e == nil)
			return success, e
		}
	case http.MethodPut:
		offset, e := strconv.ParseInt(q.Get("offset"), 10, 64)
		if e != nil || offset < 0 {
			return nil, vault.ErrPath
		}
		if r.ContentLength <= 0 || r.ContentLength > vault.ChunkSize {
			return nil, vault.ErrLimit
		}
		current := s.sessionFlow(a)
		p, e := s.uploads.Append(r.Context(), a.ID, q.Get("id"), offset, r.ContentLength, r.Header.Get("X-Upload-Prefix"), r.Header.Get("X-Chunk-SHA256"), uploadBody(w, r, current), current)
		if e == nil && p.SHA256 != "" {
			s.audit.record(a.User, ip(r), "完成分块上传", p.Path, true)
		}
		return p, e
	}
	return nil, os.ErrPermission
}
