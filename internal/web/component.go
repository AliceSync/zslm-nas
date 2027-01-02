package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func (s *Server) startComponentGate(ctx context.Context) error {
	u, err := user.Lookup(addon.Account)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 || uid >= 1000 || uid == os.Geteuid() {
		return os.ErrPermission
	}
	address := filepath.Join(s.dir, "component-sockets", addon.GateName)
	// The jail only sees the socket directory. Peer credentials are checked
	// on both sides. Session APIs, file operations and management aren't here.
	handler := addon.Gate(ctx, uid, s.componentPolicy, func(name string, e error) {
		if s.auth.allow("component-egress", 6) {
			s.audit.system("app", name+" 出口连接失败", "请核对目标授权、DNS、代理和连接状态。", "", false)
		}
	})
	srv, l, err := local.Listen(address, -1, 0666, handler)
	if err != nil {
		return err
	}
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 12 * time.Second
	s.loops.Go(func() {
		stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
		defer stop()
		defer l.Close()
		if e := srv.Serve(l); ctx.Err() == nil && e != nil {
			s.warn("附加组件网络已停止", "请检查组件出口与本机套接字。", "system", e)
		}
	})
	return nil
}

// Called under networkMu before touching the protected proxy/DNS profile.
// Existing component exchanges stop even if the proposed change is rejected.
func (s *Server) invalidateNetwork() {
	if s.networkChanged != nil {
		close(s.networkChanged)
	}
	s.networkChanged = make(chan struct{})
}

// Never let an unattended workload use an unconfirmed route. In particular
// the local agent can roll a trial back independently of the Web service.
func (s *Server) componentNetwork(ctx context.Context) (netcfg.Profile, <-chan struct{}, error) {
	if !s.networkMu.TryRLock() {
		return netcfg.Profile{}, nil, errors.New("网络设置正在变更，请稍后再试")
	}
	defer s.networkMu.RUnlock()
	if s.demo || !s.managed {
		p, err := s.networkProfile(ctx)
		return p, s.networkChanged, err
	}
	st, err := s.osCall(ctx, "proxy", "system")
	if err != nil {
		return netcfg.Profile{}, nil, err
	}
	if st.TrialID != "" {
		return netcfg.Profile{}, nil, errors.New("请先确认或还原网络设置，再连接应用服务")
	}
	return st.Settings.NetworkProfile(), s.networkChanged, nil
}

func (s *Server) watchNetwork(ctx context.Context, cancel context.CancelFunc) (netcfg.Profile, error) {
	p, changed, err := s.componentNetwork(ctx)
	if err == nil && changed != nil {
		go func() {
			select {
			case <-changed:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return p, err
}

func (s *Server) componentPolicy(ctx context.Context, build string) (addon.Policy, error) {
	d := s.store.Snapshot()
	g, ok := d.Instance(model.TaskService, "")
	a := d.Users[g.User]
	if !ok || !g.Enabled || a.Disabled || a.Role != "admin" || g.Network.Mode == "off" || !secure.Same(g.Digest, build) {
		return addon.Policy{}, os.ErrPermission
	}
	known := false
	for _, r := range addon.Releases() {
		if r.BinarySHA256 == build {
			known = true
			break
		}
	}
	if !known {
		return addon.Policy{}, os.ErrPermission
	}
	p, routes, err := s.componentNetwork(ctx)
	if err != nil {
		return addon.Policy{}, err
	}
	if d != s.store.Snapshot() {
		return addon.Policy{}, vault.ErrChanged
	}
	return addon.Policy{Network: g.Network, Base: p, Changed: s.store.Changed(d), Routes: routes}, nil
}

func taskCapabilities(r addon.Release) shop.Package {
	// Built-in adapter metadata. It is never accepted as an installable bundle.
	return shop.Package{Build: shop.Build{Digest: r.BinarySHA256, Manifest: app.Manifest{
		ID: model.TaskService, Name: "AutoTask", Version: r.Version, Publisher: "AliceSync",
		Permissions: []app.Permission{
			{Name: "list", Reason: "列出已授权目录中的任务定义。"},
			{Name: "read", Reason: "读取手动选定的 JSON 任务定义，导入后默认停用。"},
			{Name: "create", Reason: "将任务定义导出到新文件，禁止覆盖。"},
			{Name: "https", Reason: "使用代理出口发送 HTTPS 请求。核对 TLS 服务名称，证书由组件验证。"},
			{Name: "http", Reason: "允许经审核的明文 HTTP 请求。"},
		}}}}
}

func (s *Server) taskView(v *addOnView, a session) {
	d := s.store.Snapshot()
	v.Revision = d.Revision
	if !a.Admin || a.Scope != "" || v.Status == nil || !v.Status.Installed {
		return
	}
	r, err := addon.Select(v.Status.Version)
	if err != nil {
		return
	}
	p := taskCapabilities(r)
	v.Adapter = &p
	v.Homes = d.Homes(a.User)
	if g, ok := d.Instance(model.TaskService, a.User); ok {
		redacted := g.Redacted()
		if g.User != a.User {
			redacted.Directories = nil
			redacted.Network = netcfg.AppNetwork{Mode: g.Network.Mode}
		}
		v.Grant = &redacted
		if g.Enabled && g.User == a.User && g.Digest == p.Digest {
			v.Effective = s.grantInfo(g)
		}
	}
}

type componentInput struct {
	Version     string          `json:"version"`
	Action      string          `json:"action"`
	Token       string          `json:"token"`
	Revision    uint64          `json:"revision"`
	Grant       *model.Instance `json:"grant"`
	Folder      string          `json:"folder"`
	Cursor      string          `json:"cursor"`
	Query       string          `json:"query"`
	FoldersOnly bool            `json:"foldersOnly"`
	File        string          `json:"file"`
	Task        string          `json:"task"`
	Accept      bool            `json:"accept"`
}
type taskChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (s *Server) componentAction(r *http.Request, a session, in componentInput) (value any, err error) {
	if !a.Admin || a.Scope != "" || remoteLease(r) != nil || s.alive(a) != nil {
		return nil, os.ErrPermission
	}
	ctx := r.Context()
	st, err := s.taskControl(ctx, "status", "")
	if err != nil {
		return nil, err
	}
	if st == nil || !secure.Same(in.Token, st.Token) || !st.Installed || st.StorageError {
		return nil, vault.ErrChanged
	}
	rel, err := addon.Select(st.Version)
	if err != nil {
		return nil, err
	}
	p := taskCapabilities(rel)
	d := s.store.Snapshot()
	if in.Revision != d.Revision {
		return nil, vault.ErrChanged
	}
	g, ok := d.Instance(model.TaskService, a.User)
	if in.Action == "grant" {
		defer func() { s.audit.result(a.User, ip(r), "AutoTask · 更新权限", model.TaskService, err) }()
		if in.Grant == nil || in.Grant.User != a.User || ok && g.User != a.User && !in.Accept {
			return nil, os.ErrPermission
		}
		if in.Grant.Enabled {
			for _, x := range in.Grant.Network.Rules {
				if !netcfg.ComponentTarget(x) {
					return nil, errors.New("AutoTask 只接受公网 HTTP 或 HTTPS 目标")
				}
			}
		}
		if err = s.configureInstance(ctx, *in.Grant, p, in.Revision); err != nil {
			return nil, err
		}
		return success, nil
	}
	if !st.Running || !ok || g.User != a.User || !g.Enabled || p.Digest != g.Digest || !declared(g, p.Manifest) {
		return nil, os.ErrPermission
	}
	alive := func() bool { return d == s.store.Snapshot() && s.alive(a) == nil && ctx.Err() == nil }
	call := func(method, uri, body string) (json.RawMessage, error) {
		req := addon.Request{Method: method, Path: uri, Body: body}
		if _, e := req.Route(); e != nil || !alive() {
			return nil, os.ErrPermission
		}
		res, e := addon.Relay(ctx, req)
		if e != nil {
			return nil, e
		}
		if !alive() {
			return nil, vault.ErrChanged
		}
		if res.Status < 200 || res.Status >= 300 {
			return nil, errors.New("组件未接受任务，请核对任务格式和启用的功能")
		}
		return res.Body, nil
	}
	if in.Action == "tasks" {
		b, e := call("GET", "/api/state", "")
		var summary struct {
			Tasks []taskChoice `json:"tasks"`
		}
		if e != nil {
			return nil, e
		}
		if json.Unmarshal(b, &summary) != nil {
			return nil, addon.ErrRequest
		}
		return summary, nil
	}
	if !model.Clean(in.Folder) || !d.Can(g.Principal(), in.Folder, model.Browse) {
		return nil, os.ErrPermission
	}
	ctx, leave, e := s.ioGate.track(ctx, nil, in.Folder)
	if e != nil {
		return nil, e
	}
	defer leave()
	if in.Action == "browse" {
		kind := "any"
		if in.FoldersOnly {
			kind = "dir"
		}
		return s.files.PickPage(ctx, g.Principal(), in.Folder, in.Cursor, 100, kind, in.Query)
	}
	name := in.Folder + "/" + in.File
	if !in.Accept || !model.Clean(name) || path.Base(name) != in.File || !strings.HasSuffix(strings.ToLower(in.File), ".json") {
		return nil, addon.ErrRequest
	}
	defer func() { s.audit.result(a.User, ip(r), "AutoTask · "+in.Action, name, err) }()
	const maxDefinition = 2 << 20
	switch in.Action {
	case "import":
		f, entry, e := s.files.Read(g.Principal(), name)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		if entry.Size > maxDefinition {
			return nil, vault.ErrLimit
		}
		raw, e := io.ReadAll(io.LimitReader(f, maxDefinition+1))
		if e != nil || len(raw) > maxDefinition {
			return nil, vault.ErrLimit
		}
		spec, e := call("POST", "/api/definition", string(raw))
		if e != nil {
			return nil, e
		}
		var task struct {
			Enabled bool
			Action  struct{ Type string }
		}
		if json.Unmarshal(spec, &task) != nil || task.Enabled || task.Action.Type == "" || task.Action.Type == "command" || task.Action.Type == "script" {
			return nil, addon.ErrRequest
		}
		if _, e = call("POST", "/api/tasks", string(spec)); e != nil {
			return nil, e
		}
	case "export":
		if len(in.Task) != 26 || !d.Can(g.Principal(), in.Folder, model.Create) {
			return nil, os.ErrPermission
		}
		b, e := call("GET", "/api/tasks/"+in.Task+"/export", "")
		if e != nil {
			return nil, e
		}
		var check struct {
			Format string
			Task   struct{ Enabled bool }
		}
		if len(b) > maxDefinition || json.Unmarshal(b, &check) != nil || check.Format != "autotask/v3" || check.Task.Enabled {
			return nil, addon.ErrRequest
		}
		_, e = s.files.Put(ctx, g.Principal(), name, bytes.NewReader(b), vault.WriteOptions{Limit: maxDefinition, Authorize: alive})
		if e != nil {
			return nil, e
		}
	default:
		return nil, addon.ErrRequest
	}
	return success, nil
}
