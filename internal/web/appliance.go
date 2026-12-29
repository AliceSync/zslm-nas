package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/AliceSync/go-nas/internal/appliance"
	"github.com/AliceSync/go-nas/internal/host"
	"github.com/AliceSync/go-nas/internal/secure"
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
		reply.System.Settings.Network.Password = ""
	}
	switch in.Action {
	case "network", "network-keep", "network-restore", "status", "monitor", "settings", "upgrade", "driver", "check", "activate":
		s.maintenance.record(*reply.System)
	}
	return *reply.System, nil
}
func (s *Server) activate(a session, secret, key string) (appliance.Status, error) {
	if !a.Admin || !s.managed {
		return appliance.Status{}, os.ErrPermission
	}
	if _, e := appliance.Credentials(secret, key); e != nil {
		return appliance.Status{}, e
	}
	s.systemMu.Lock()
	defer s.systemMu.Unlock()
	if _, ok := s.valid(a.ID, false); !ok {
		return appliance.Status{}, errExpired
	}
	if s.store.Snapshot().Users[a.User].Password.Check(secret) {
		return appliance.Status{}, errors.New("请使用不同于网页密码的独立系统密码")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return s.system(ctx, appliance.Request{Action: "activate", User: a.User, Secret: secret, Key: key})
}
func (s *Server) systemAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin {
		return nil, os.ErrPermission
	}
	if !s.managed {
		return nil, errors.New("请使用专用系统安装脚本启用此功能")
	}
	if r.Method == http.MethodGet {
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
		return s.osCall(r.Context(), "status", a.User)
	}
	var in struct {
		Action   string             `json:"action"`
		TrialID  string             `json:"trialId"`
		Password string             `json:"password"`
		Secret   string             `json:"systemPassword"`
		Key      string             `json:"publicKey"`
		Settings appliance.Settings `json:"settings"`
		Driver   string             `json:"driver"`
		Confirm  string             `json:"confirm"`
	}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	if in.Action != "check" {
		if err := s.confirm(a, in.Password); err != nil {
			return nil, err
		}
	}
	var out appliance.Status
	var err error
	switch in.Action {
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
		if in.Action == "network" && s.downloads.Busy() {
			return nil, errors.New("请等待下载任务结束，或先取消任务再更改网络")
		}
		ctx, done := context.WithTimeout(context.Background(), 90*time.Second)
		defer done()
		out, err = s.system(ctx, appliance.Request{Action: in.Action, User: a.User, Settings: in.Settings, TrialID: in.TrialID})
	case "activate":
		if secure.Same(in.Secret, in.Password) {
			return nil, errors.New("请设置与网页登录不同的密码")
		}
		out, err = s.activate(a, in.Secret, in.Key)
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
	s.audit.record(a.User, ip(r), "系统 · "+in.Action, in.Driver, err == nil)
	return out, err
}
