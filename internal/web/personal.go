package web

import (
	"net/http"
	"os"

	"github.com/AliceSync/go-nas/gnapp"
	"github.com/AliceSync/go-nas/internal/market"
)

// Application data is private even in the admin UI. There is no user selector.
// Access remains possible after the publisher, package or grant is removed.
func (s *Server) personalAPI(w http.ResponseWriter, r *http.Request, a session) (result any, err error) {
	req := market.Request{Action: "personal", User: a.User}
	if r.Method == http.MethodPost {
		var in struct {
			Action   string `json:"action"`
			ID       string `json:"id"`
			Revision string `json:"revision"`
			Password string `json:"password"`
			Confirm  string `json:"confirm"`
		}
		if e := input(w, r, &in); e != nil {
			return nil, e
		}
		if !gnapp.ID.MatchString(in.ID) || (in.Action != "exportData" && in.Action != "clearData") {
			return nil, os.ErrPermission
		}
		if in.Action == "clearData" && in.Confirm != "ERASE "+in.ID {
			return nil, os.ErrPermission
		}
		if e := s.confirm(a, in.Password); e != nil {
			return nil, e
		}
		req.Action, req.ID, req.Digest, req.Confirm = in.Action, in.ID, in.Revision, in.Confirm
		defer func() { s.audit.record(a.User, ip(r), "个人应用数据 · "+in.Action, in.ID, err == nil) }()
	}
	s.marketMu.RLock()
	defer s.marketMu.RUnlock()
	if _, ok := s.valid(a.ID, false); !ok {
		return nil, errExpired
	}
	out, e := s.market(r.Context(), req)
	if e != nil {
		return nil, e
	}
	switch req.Action {
	case "personal":
		return map[string]any{"entries": out.Personal}, nil
	case "exportData":
		return map[string]any{"data": out.Data, "sha256": gnapp.Hash(out.Data)}, nil
	default:
		return success, nil
	}
}
