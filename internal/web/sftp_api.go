package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sftp"
)

func (s *Server) sftpAvailable() bool {
	s.sftp.mu.Lock()
	defer s.sftp.mu.Unlock()
	return s.demo || s.sftp.ready
}

func (s *Server) shareInfo(ctx context.Context, a session) any {
	data := s.store.Snapshot()
	devices := []map[string]any{}
	for _, v := range data.Users[a.User].SFTP {
		devices = append(devices, map[string]any{"id": v.ID, "label": v.Label, "root": v.Root, "mode": v.Mode, "expires": v.Expires, "active": v.Active(time.Now()), "fingerprint": secure.KeyFingerprint(v.Hash)})
	}
	available := s.sftpAvailable()
	out := map[string]any{"available": available, "devices": devices, "username": sftp.Login, "port": 2022, "enabled": data.SFTPEnabled, "running": false}
	if !available {
		return out
	}
	probe, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	st, err := s.host.Do(probe, host.Request{Op: "sftp", Action: "status"})
	if err != nil || st.SFTP == nil {
		out["warning"] = "无法核对独立 SFTP 服务运行状态"
		return out
	}
	out["running"] = st.SFTP.Running && data.SFTPEnabled
	out["fingerprint"] = st.SFTP.Fingerprint
	if st.SFTP.Running != data.SFTPEnabled || st.SFTP.Enabled != data.SFTPEnabled {
		out["warning"] = "服务启动状态与授权不一致，请在本机重新应用设置。"
	}
	return out
}

func (s *Server) shareAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !s.managed || a.Scope != "" || remoteLease(r) != nil {
		return nil, os.ErrPermission
	}
	if r.Method == http.MethodGet {
		return s.shareInfo(r.Context(), a), nil
	}
	var in struct {
		Action    string `json:"action"`
		ID        string `json:"id"`
		Label     string `json:"label"`
		PublicKey string `json:"publicKey"`
		Root      string `json:"root"`
		Mode      string `json:"mode"`
		Days      int    `json:"days"`
	}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	s.systemMu.Lock()
	defer s.systemMu.Unlock()
	if err := s.alive(a); err != nil {
		return nil, err
	}
	var err error
	switch in.Action {
	case "enable", "disable":
		if !a.Admin {
			return nil, os.ErrPermission
		}
		enable := in.Action == "enable"
		if enable && !s.sftpAvailable() {
			return nil, errors.New("请先检查 SFTP 独立账户与本机接口")
		}
		set := func(flag bool) error {
			return s.store.Update(func(d *model.State) error { d.SFTPEnabled = flag; return nil })
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 50*time.Second)
		defer cancel()
		// Revoke first when stopping. When starting, no key is granted before
		// the separately supervised sshd has confirmed successful activation.
		if !enable {
			err = set(false)
			if err == nil {
				s.pruneShares()
			}
		}
		// Even on a full system disk, attempt to stop the separate service.
		// Report both failures so the administrator can correct persistent state.
		_, changeErr := s.host.Do(ctx, host.Request{Op: "sftp", Action: in.Action})
		err = errors.Join(err, changeErr)
		if err == nil && enable {
			if err = set(true); err != nil {
				_, stopErr := s.host.Do(ctx, host.Request{Op: "sftp", Action: "disable"})
				err = errors.Join(err, stopErr)
			}
		}
	case "add", "revoke":
		roots := []string{}
		if in.Action == "add" {
			if !s.sftpAvailable() || !model.Clean(in.Root) || in.Root == "/" || !s.store.Snapshot().Can(a.User, in.Root, model.Browse) {
				return nil, os.ErrPermission
			}
			roots = []string{in.Root}
		}
		err = s.files.Policy(roots, true, func(d *model.State) error {
			u, ok := d.Users[a.User]
			if !ok || u.Disabled || u.Revision != a.Revision {
				return errExpired
			}
			if in.Action == "add" {
				if !d.Can(a.User, in.Root, model.Browse) || in.Mode == "add" && !d.Can(a.User, in.Root, model.Create) {
					return os.ErrPermission
				}
				if err := u.IssueSFTP(in.Label, in.Root, in.Mode, in.PublicKey, in.Days, time.Now()); err != nil {
					return err
				}
			} else {
				i := slices.IndexFunc(u.SFTP, func(t model.SFTPDevice) bool { return t.ID == in.ID })
				if i < 0 {
					return os.ErrNotExist
				}
				u.SFTP = slices.Delete(u.SFTP, i, i+1)
			}
			d.Users[a.User] = u
			return nil
		})
		if err == nil {
			s.pruneShares()
		}
	default:
		return nil, os.ErrInvalid
	}
	s.audit.record(a.User, ip(r), "SFTP 授权", in.Action, err == nil)
	if err != nil {
		return nil, err
	}
	return s.shareInfo(r.Context(), a), nil
}
