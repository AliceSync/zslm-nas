package web

import (
	"net/http"
	"os"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func (s *Server) programAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !s.managed || s.demo || !a.Admin || a.Scope != "" || remoteLease(r) != nil {
		return nil, os.ErrPermission
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	owner := secure.Digest("program\x00" + a.ID)
	if r.Method == "PUT" {
		target, ok := s.host.(appliance.ProgramFiles)
		if !ok || r.ContentLength > appliance.MaxProgramUpload {
			return nil, os.ErrInvalid
		}
		if !s.auth.allow("program:"+a.User, 6) {
			return nil, errSlow
		}
		info, e := target.PrepareProgram(r.Context(), owner, r.Header.Get("Content-Type"), http.MaxBytesReader(w, r.Body, appliance.MaxProgramUpload))
		s.audit.result(a.User, ip(r), "系统 · 验证程序更新", info.Version+" "+info.Build, e)
		if e != nil {
			return nil, e
		}
		if e = s.alive(a); e != nil {
			return nil, e
		}
		return info, nil
	}
	req := host.Request{Op: "program", Action: "status", Owner: owner}
	title := ""
	if r.Method == "POST" {
		var in struct {
			ID     string `json:"id"`
			Action string `json:"action"`
		}
		if e := input(w, r, &in); e != nil {
			return nil, e
		}
		if !secure.Hex(in.ID, 16) || in.Action != "install" && in.Action != "discard" {
			return nil, os.ErrInvalid
		}
		req.Token, req.Action = in.ID, in.Action
		title = "系统 · 安装已签名的程序更新"
		if in.Action == "discard" {
			title = "系统 · 清理程序更新预览"
		}
	}
	reply, e := s.host.Do(r.Context(), req)
	if title != "" {
		s.audit.result(a.User, ip(r), title, req.Token, e)
	}
	if e != nil {
		return nil, e
	}
	if reply.Program == nil {
		return nil, host.ErrUnavailable
	}
	return reply.Program, nil
}
