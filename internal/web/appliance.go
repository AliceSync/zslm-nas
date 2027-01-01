package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func (s *Server) osCall(ctx context.Context, action, user string) (appliance.Status, error) {
	return s.system(ctx, appliance.Request{User: user, Action: action})
}
func (s *Server) system(ctx context.Context, in appliance.Request) (appliance.Status, error) {
	if !s.managed {
		return appliance.Status{}, errors.New("当前安装未接管系统，请在专用 Debian 主机上使用安装脚本")
	}
	reply, err := s.host.Do(ctx, host.Request{Op: "appliance", System: &in})
	if err != nil {
		return appliance.Status{}, err
	}
	if reply.System == nil {
		return appliance.Status{}, errors.New("主机代理未返回系统状态")
	}
	if in.Action != "proxy" {
		reply.System.HasPassword = reply.System.Settings.Network.Password != ""
		reply.System.Settings.Network, reply.System.RoutePasswords = reply.System.Settings.Network.Redacted()
	}
	switch in.Action {
	case "network", "network-keep", "network-restore", "status", "monitor", "settings", "upgrade", "driver", "check", "package-plan", "package-apply", "activate":
		s.maintenance.record(*reply.System)
	}
	return *reply.System, nil
}
func (s *Server) activate(a session, action, secret, key string, pending bool) (appliance.Status, error) {
	s.systemMu.Lock()
	defer s.systemMu.Unlock()
	return s.applyIdentity(a, action, secret, key, pending)
}

// Serialized with admin role changes, password resets and OS account revocation.
func (s *Server) applyIdentity(a session, action, secret, key string, pending bool) (appliance.Status, error) {
	var zero appliance.Status
	if !a.Admin || !s.managed {
		return zero, os.ErrPermission
	}
	if err := s.alive(a); err != nil {
		return zero, err
	}
	u := s.store.Snapshot().Users[a.User]
	if pending && !u.PendingSSH {
		return zero, nil
	}
	if action != "public-key" {
		if _, err := appliance.Credentials(secret, key); err != nil {
			return zero, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := s.system(ctx, appliance.Request{Action: action, User: a.User, Secret: secret, Key: key})
	if err != nil || action == "public-key" {
		return st, err
	}
	separate := action != "sync" && !u.Password.Check(secret)
	err = s.store.Update(func(d *model.State) error {
		current := d.Users[a.User]
		if current.Revision != a.Revision || current.Role != "admin" || current.Disabled {
			return errExpired
		}
		current.SeparateSSH = separate
		current.PendingSSH = false
		d.Users[a.User] = current
		return nil
	})
	if err != nil {
		if _, e := s.osCall(ctx, "revoke", a.User); e != nil {
			return zero, errors.New("系统账户状态未保存且停用失败，请在本机核对")
		}
	}
	return st, err
}

func publicReport(st appliance.Status, a session) appliance.Status {
	if p := st.Report.Plan; p != nil {
		if p.Owner != secure.Digest(a.ID) || st.Report.Kind != "package-plan" || st.Report.Status != "ok" || !time.Now().Before(p.Until) {
			st.Report.Plan = nil
		} else {
			plan := *p
			plan.Owner = ""
			st.Report.Plan = &plan
		}
	}
	return st
}
func (s *Server) systemAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin {
		return nil, os.ErrPermission
	}
	if !s.managed {
		return nil, errors.New("请使用专用系统安装脚本启用此功能")
	}
	if r.Method == http.MethodGet {
		if view := r.URL.Query().Get("view"); view == "progress" || view == "history" {
			st, e := s.osCall(r.Context(), view, a.User)
			if view == "history" {
				if e != nil {
					return nil, e
				}
				// An interrupted task can leave a current report without an entry
				// in the archive. Never expose plans, ownership proofs or live tokens.
				if now, err := s.osCall(r.Context(), "progress", a.User); err == nil && now.Report.Status != "" {
					latest := now.Report
					if len(st.History) == 0 || latest.ID != st.History[0].ID || !latest.Started.Equal(st.History[0].Started) {
						st.History = append([]appliance.Report{latest}, st.History...)
					}
				}
				for i := range st.History {
					st.History[i].Plan = nil
					st.History[i].Pending = nil
					st.History[i].BootID = ""
				}
				return st.History, nil
			}
			return publicReport(st, a).Report, e
		}
		if r.URL.Query().Get("view") == "packages" {
			st, e := s.osCall(r.Context(), "packages", a.User)
			if e == nil && st.Inventory == nil {
				e = errors.New("软件包清单暂时不可用")
			}
			return st.Inventory, e
		}
		if r.URL.Query().Get("view") == "identity" {
			return s.osCall(r.Context(), "whoami", a.User)
		}
		st, e := s.osCall(r.Context(), "status", a.User)
		return publicReport(st, a), e
	}
	var in struct {
		JobID     string              `json:"jobId"`
		PlanID    string              `json:"planId"`
		Selection appliance.Selection `json:"selection"`
		Action    string              `json:"action"`
		TrialID   string              `json:"trialId"`
		Secret    string              `json:"systemPassword"`
		Key       string              `json:"publicKey"`
		Settings  appliance.Settings  `json:"settings"`
		Driver    string              `json:"driver"`
		Confirm   string              `json:"confirm"`
	}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	if in.Action != "check" {
		if err := s.alive(a); err != nil {
			return nil, err
		}
	}
	var out appliance.Status
	var err error
	switch in.Action {
	case "stop-maintenance":
		if in.Confirm != "STOP" || !secure.Hex(in.JobID, 16) {
			return nil, os.ErrPermission
		}
		out, err = s.system(r.Context(), appliance.Request{Action: in.Action, User: a.User, JobID: in.JobID})
	case "network-test":
		if s.demo {
			return nil, errors.New("本机演示不发起外部连接")
		}
		st, e := s.osCall(r.Context(), "proxy", a.User)
		if e != nil {
			return nil, e
		}
		ctx, done := context.WithTimeout(r.Context(), 25*time.Second)
		defer done()
		checks := st.Settings.NetworkProfile().ProbeUpdates(ctx)
		s.audit.record(a.User, ip(r), "网络诊断", "deb.debian.org", checks.TLS)
		return checks, nil
	case "network", "network-keep", "network-restore":
		s.networkMu.Lock()
		defer s.networkMu.Unlock()
		if in.Action == "network" && s.extra != nil && s.extra.busy() {
			return nil, errors.New("请等待下载任务结束，或先取消任务再更改网络")
		}
		if in.Action != "network-keep" {
			s.invalidateNetwork()
		}
		ctx, done := context.WithTimeout(context.Background(), 90*time.Second)
		defer done()
		out, err = s.system(ctx, appliance.Request{Action: in.Action, User: a.User, Settings: in.Settings, TrialID: in.TrialID})
	case "activate", "public-key":
		out, err = s.activate(a, in.Action, in.Secret, in.Key, false)
	case "package-plan", "package-apply":
		out, err = s.system(r.Context(), appliance.Request{Action: in.Action, User: a.User, Owner: secure.Digest(a.ID), PlanID: in.PlanID, Selection: in.Selection})
	case "settings", "check", "upgrade", "driver":
		if in.Action == "upgrade" && in.Confirm != "UPDATE" || in.Action == "driver" && in.Confirm != "INSTALL" {
			return nil, errors.New("请核对系统维护确认短语")
		}
		if in.Action != "driver" {
			in.Driver = ""
		}
		out, err = s.system(r.Context(), appliance.Request{Action: in.Action, User: a.User, Settings: in.Settings, Driver: in.Driver})
	default:
		return nil, os.ErrPermission
	}
	detail := in.Driver
	if in.Action == "stop-maintenance" {
		detail = in.JobID
	}
	if in.Action == "package-plan" {
		detail = strings.Join(in.Selection.Names, ", ")
	}
	job := ""
	if err == nil {
		switch in.Action {
		case "check", "upgrade", "driver", "package-plan", "package-apply":
			if out.Report.Kind == in.Action {
				job = out.Report.ID
			}
		case "stop-maintenance":
			if out.Report.ID == in.JobID {
				job = in.JobID
			}
		}
	}
	s.audit.operation(a.User, ip(r), "系统 · "+in.Action, detail, job, err)
	return publicReport(out, a), err
}
