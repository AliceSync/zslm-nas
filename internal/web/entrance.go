package web

import (
	"context"
	"net"
	"net/http"
	"os"
	"strconv"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/ports"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func (s *Server) entranceAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin || a.Scope != "" || s.ports == nil || remoteLease(r) != nil {
		return nil, os.ErrPermission
	}
	if r.Method == "GET" {
		// NAT may present a different browser port. Only the server's
		// actual TCP listener can establish that the trial was reached.
		st := s.ports.Status()
		addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
		var tls secure.TLSStatus
		if s.webTLS != nil {
			tls = s.webTLS.Status()
		}
		return struct {
			ports.Status
			Certificate secure.TLSStatus `json:"certificate"`
			Reached     bool             `json:"reached"`
		}{st, tls, ok && st.Trial != nil && addr.Port == st.Trial.Port}, nil
	}
	var in struct {
		Action  string `json:"action"`
		TrialID string `json:"trialId"`
		ports.Config
	}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	if err := s.alive(a); err != nil {
		return nil, err
	}
	sync := func(port int) error {
		if !s.managed || s.demo {
			return nil
		}
		_, err := s.host.Do(context.WithoutCancel(r.Context()), host.Request{Op: "firewall", Action: "sync", Slot: port, Listener: s.ports.Status().Port})
		return err
	}
	var err error
	switch in.Action {
	case "try":
		err = s.ports.Try(in.Config)
		if err == nil {
			if err = sync(in.Port); err != nil {
				status := s.ports.Status()
				if status.Trial != nil && status.Trial.Port == in.Port {
					_ = s.ports.Cancel(status.TrialID)
				}
				_ = sync(0)
			}
		}
	case "confirm":
		addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
		if !ok {
			return nil, os.ErrPermission
		}
		in.Port = addr.Port
		err = s.ports.Confirm(addr.Port, in.TrialID)
	case "cancel":
		err = s.ports.Cancel(in.TrialID)
	default:
		return nil, os.ErrInvalid
	}
	if err == nil && in.Action != "try" {
		err = sync(0)
	}
	s.audit.result(a.User, ip(r), "网页端口 · "+in.Action, strconv.Itoa(in.Port), err)
	return s.ports.Status(), err
}
