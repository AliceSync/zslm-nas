package web

import (
	"net/http"
	"os"
	"strconv"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func (s *Server) uploadAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	who, err := filePrincipal(r, a)
	if err != nil {
		return nil, err
	}
	owner := a.ID
	if who != a.User {
		owner += ".personal"
	}
	q := r.URL.Query()
	switch r.Method {
	case http.MethodGet:
		if id := q.Get("id"); id != "" {
			return s.uploads.Get(owner, id)
		}
		return s.uploads.List(owner), nil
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
			_, leave, err := s.ioGate.enter(w, r, in.Path)
			if err != nil {
				return nil, err
			}
			defer leave()
			p, e := s.uploads.Begin(owner, who, in.Path, in.Size)
			s.audit.result(a.User, ip(r), "分块上传", in.Path, e)
			return p, e
		case "cancel":
			p, e := s.uploads.Cancel(owner, in.ID)
			s.audit.result(a.User, ip(r), "取消分块上传", p, e)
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
		job, e := s.uploads.Get(owner, q.Get("id"))
		if e != nil {
			return nil, e
		}
		r, leave, e := s.ioGate.enter(w, r, job.Path)
		if e != nil {
			return nil, e
		}
		defer leave()
		current := s.sessionFlow(a)
		p, e := s.uploads.Append(r.Context(), owner, q.Get("id"), offset, r.ContentLength, r.Header.Get("X-Upload-Prefix"), r.Header.Get("X-Chunk-SHA256"), uploadBody(w, r, current), current)
		if e != nil {
			// Never write upload identifiers or content digests to the journal.
			// A cancelled or foreign handle must not reveal the owner's path.
			if current, lookup := s.uploads.Get(owner, q.Get("id")); lookup == nil {
				s.audit.result(a.User, ip(r), "写入上传分块", current.Path, e)
			}
		} else if p.SHA256 != "" {
			s.audit.record(a.User, ip(r), "完成分块上传", p.Path, true)
		}
		return p, e
	}
	return nil, os.ErrPermission
}
