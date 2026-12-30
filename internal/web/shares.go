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
	"github.com/AliceSync/zslm-nas/internal/vault"
)

type shareInput struct {
	Action   string   `json:"action"`
	Protocol string   `json:"protocol"`
	Revision uint64   `json:"revision"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Root     string   `json:"root"`
	Mode     string   `json:"mode"`
	Days     int      `json:"days"`
	Host     string   `json:"host"`
	Clients  []string `json:"clients"`
	Guest    bool     `json:"guest"`
}

func exportList(list []model.Share, protocol string, visible bool) []model.Share {
	out := []model.Share{}
	for _, g := range list {
		if g.Protocol != protocol || !visible && !g.Enabled {
			continue
		}
		if visible {
			g.Digest = ""
		}
		out = append(out, g)
	}
	return out
}

func (s *Server) external(ctx context.Context, op, protocol string, grants []model.Share) (host.ExportStatus, error) {
	if !s.managed && !s.demo {
		return host.ExportStatus{}, errors.New("此协议需要受管 Debian 主机")
	}
	reply, e := s.host.Do(ctx, host.Request{Op: "exports", Name: protocol, Action: op, Exports: grants})
	if e != nil {
		return host.ExportStatus{}, e
	}
	if reply.Export == nil {
		return host.ExportStatus{}, errors.New("共享组件没有返回有效状态")
	}
	return *reply.Export, nil
}

func (s *Server) sharesAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin || a.Scope != "" || remoteLease(r) != nil {
		return nil, os.ErrPermission
	}
	if r.Method == http.MethodGet {
		protocol := r.URL.Query().Get("protocol")
		d := s.store.Snapshot()
		list := exportList(d.Shares, protocol, true)
		engine := host.ExportStatus{Installed: true, Running: slices.ContainsFunc(list, func(g model.Share) bool { return g.Active(time.Now()) })}
		if model.NativeShare(protocol) {
			var e error
			engine, e = s.external(r.Context(), "status", protocol, nil)
			if e != nil {
				engine.Warning = e.Error()
			} else if !engine.Running && engine.Installed && engine.Warning == "" && slices.ContainsFunc(list, func(g model.Share) bool { return g.Enabled }) {
				engine.Warning = "共享尚未运行，请检查监听地址和存储池，或在日志中心查看系统事件。"
			}
		} else if protocol != "webdav" {
			return nil, os.ErrPermission
		}
		return map[string]any{"revision": d.Revision, "shares": list, "engine": engine, "interfaces": s.media.Status().Interfaces}, nil
	}
	var in shareInput
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if !model.NativeShare(in.Protocol) && in.Protocol != "webdav" {
		return nil, os.ErrPermission
	}
	if !s.exportMu.TryLock() {
		return nil, errors.New("正在应用其他共享设置，请稍后重试")
	}
	defer s.exportMu.Unlock()
	if e := r.Context().Err(); e != nil {
		return nil, e
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	d := s.store.Snapshot()
	if d.Revision != in.Revision {
		return nil, vault.ErrChanged
	}
	target := in.Name
	if g, ok := d.Shared(in.ID); ok {
		target = g.Name
	}
	out, e := s.changeShare(r.Context(), a, d, in)
	s.audit.result(a.User, ip(r), "共享协议 · "+in.Action, in.Protocol+" "+target, e)
	return out, e
}

func (s *Server) changeShare(ctx context.Context, a session, d *model.State, in shareInput) (any, error) {
	list := slices.Clone(d.Shares)
	now := time.Now().UTC()
	idx := slices.IndexFunc(list, func(g model.Share) bool { return g.ID == in.ID && g.Protocol == in.Protocol })
	native := model.NativeShare(in.Protocol)
	var next model.Share
	if in.Action == "add" {
		if in.ID != "" {
			return nil, os.ErrPermission
		}
	} else if in.Action == "retry" && native {
		return s.activateShares(ctx, in.Protocol, d.Shares), nil
	} else if idx < 0 {
		return nil, os.ErrNotExist
	} else {
		next = list[idx]
	}
	var key string
	switch in.Action {
	case "add", "update":
		if in.Days < 0 || in.Days > 365 {
			return nil, errors.New("有效期应为 1 至 365 天，填 0 表示长期有效")
		}
		next = model.Share{Protocol: in.Protocol, Name: in.Name, Mode: in.Mode, Root: in.Root, Guest: in.Guest, Clients: in.Clients, Host: in.Host, Created: now, Enabled: true}
		if in.Days != 0 {
			next.Expires = now.Add(time.Duration(in.Days) * 24 * time.Hour)
		}
	case "enable", "disable":
		next.Enabled = in.Action == "enable"
		if next.Enabled && !next.Active(now) {
			return nil, errors.New("共享已过期，请编辑后重新授权")
		}
	case "rotate":
		if next.Guest {
			return nil, errors.New("访客共享没有密码")
		}
		next.Digest = ""
	case "delete":
		list = slices.Delete(list, idx, idx+1)
	default:
		return nil, os.ErrPermission
	}
	var validate []string
	if in.Action != "delete" {
		next.ID = secure.Random(16)
		if next.Enabled {
			validate = []string{next.Root}
		}
		if !next.Guest && next.Digest == "" {
			key = secure.Random(18)
			if next.Protocol == "smb" || next.Protocol == "ftp" {
				out, e := s.host.Do(ctx, host.Request{Op: "exports", Name: next.Protocol, Action: "password", Token: key})
				if e != nil {
					return nil, e
				}
				next.Digest = out.Text
			} else {
				next.Digest = secure.Digest(key)
			}
		}
		if idx < 0 {
			list = append(list, next)
		} else {
			list[idx] = next
		}
	}
	if e := model.ValidateShares(list); e != nil {
		return nil, e
	}
	if len(validate) > 0 {
		entry, e := s.files.Stat(a.User, validate[0])
		if e != nil {
			return nil, e
		}
		if !entry.Dir {
			return nil, vault.ErrPath
		}
	}
	// Revoke a native server's namespace and live sessions before changing
	// any directory bindings. The pre-commit stop also protects offline pools.
	if native && len(exportList(d.Shares, in.Protocol, false)) > 0 {
		if _, e := s.external(ctx, "stop", in.Protocol, nil); e != nil {
			return nil, e
		}
	}
	e := s.files.Policy(validate, true, func(current *model.State) error {
		if current.Revision != d.Revision {
			return vault.ErrChanged
		}
		if e := s.alive(a); e != nil {
			return e
		}
		current.Shares = list
		return nil
	})
	if e != nil {
		return nil, e
	}
	result := map[string]any{"id": next.ID, "revision": d.Revision + 1}
	if key != "" {
		result["password"] = key
		result["login"] = next.Login()
	}
	if native {
		// Configuration is durable even when a package, IP or storage volume
		// is temporarily unavailable. Preserve the one-time password response.
		status := s.activateShares(context.WithoutCancel(ctx), in.Protocol, list)
		result["engine"] = status
	}
	return result, nil
}

func (s *Server) activateShares(ctx context.Context, p string, list []model.Share) host.ExportStatus {
	bound, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	selected := exportList(list, p, false)
	op := "apply"
	if len(selected) == 0 {
		op = "stop"
	}
	st, e := s.external(bound, op, p, selected)
	if e != nil {
		st.Warning = e.Error()
	}
	if st.Warning != "" {
		s.audit.system(p, "共享服务未就绪", st.Warning, "", false)
	}
	return st
}

// Native daemons have no independent boot authorization. Start only after
// the policy is available. A slow or unavailable component cannot delay
// HTTPS, and a failing daemon is retried with bounded backoff.
func (s *Server) watchShares(ctx context.Context) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	next := map[string]time.Time{}
	failures := map[string]int{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		// Status checks may be slow while systemd starts. Never block a
		// revocation behind a sequence of probes. Check the snapshot again
		// under the mutation lock before activating a dormant service.
		d := s.store.Snapshot()
		list := d.Shares
		var rows []alert
		for _, p := range []string{"smb", "ftp", "nfs"} {
			if len(exportList(list, p, false)) == 0 {
				delete(next, p)
				delete(failures, p)
				continue
			}
			st, e := s.external(ctx, "status", p, nil)
			if ctx.Err() != nil {
				break
			}
			if e == nil && !st.Running && st.Installed && time.Now().After(next[p]) {
				if !s.exportMu.TryLock() {
					continue
				}
				if d != s.store.Snapshot() {
					s.exportMu.Unlock()
					break
				}
				st = s.activateShares(ctx, p, list)
				s.exportMu.Unlock()
				failures[p]++
				next[p] = time.Now().Add((15 * time.Second) << min(5, failures[p]))
			}
			if e == nil && st.Running {
				delete(failures, p)
				delete(next, p)
				continue
			}
			label := map[string]string{"smb": "SMB", "nfs": "NFS", "ftp": "FTPS"}[p]
			rows = append(rows, alert{Level: "orange", Title: label + " 共享未就绪", Detail: "请在系统设置的共享协议中检查组件、监听地址和存储池，并查看服务日志。", App: "shares", Tab: p})
		}
		if d == s.store.Snapshot() {
			s.shareAlerts.set(rows)
			timer.Reset(30 * time.Second)
		} else {
			timer.Reset(5 * time.Second)
		}
	}
}
