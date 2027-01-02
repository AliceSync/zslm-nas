package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

const addOnPath = "/api/addons/autotask"

type addOnState struct {
	mu       sync.Mutex
	progress *addOnProgress
	calls    chan struct{}
}
type addOnProgress struct {
	Phase  string `json:"phase"`
	Total  int64  `json:"total,omitempty"`
	Loaded int64  `json:"loaded,omitempty"`
}
type addOnView struct {
	Releases  []addon.Release   `json:"releases"`
	Status    *addon.Status     `json:"status,omitempty"`
	Operation *addOnProgress    `json:"operation,omitempty"`
	Demo      bool              `json:"demo"`
	Revision  uint64            `json:"revision"`
	Adapter   *shop.Package     `json:"adapter,omitempty"`
	Homes     []string          `json:"homes,omitempty"`
	Grant     *model.Instance   `json:"grant,omitempty"`
	Effective []model.Directory `json:"effective,omitempty"`
	Usage     *addon.Usage      `json:"usage,omitempty"`
}

func (a *addOnState) current() *addOnProgress {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.progress == nil {
		return nil
	}
	p := *a.progress
	return &p
}
func (a *addOnState) begin(name string, bytes int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.progress != nil {
		return false
	}
	a.progress = &addOnProgress{Phase: name, Total: bytes}
	return true
}
func (a *addOnState) phase(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.progress.Phase = name
}
func (a *addOnState) loaded(n int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.progress.Loaded = n
}
func (a *addOnState) end() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.progress = nil
}

func (s *Server) taskControl(ctx context.Context, action, token string) (*addon.Status, error) {
	reply, e := s.host.Do(ctx, host.Request{Op: "autotask", Action: action, Token: token})
	if e != nil {
		return nil, e
	}
	if reply.AutoTask == nil {
		return nil, addon.ErrUnavailable
	}
	return reply.AutoTask, nil
}
func (s *Server) autoTaskAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !a.Admin {
		return nil, os.ErrPermission
	}
	// Some read-only host adapters (including the relay lab) do not
	// provide an installation channel. Advertise an empty catalog there.
	// They must never fall through to the machine's local instance.
	if _, supported := s.host.(addon.Installer); !supported && !s.demo {
		if r.Method != http.MethodGet || r.URL.Path != addOnPath {
			return nil, os.ErrPermission
		}
		return addOnView{Releases: []addon.Release{}, Status: &addon.Status{}}, nil
	}
	if r.URL.Path != addOnPath {
		if s.demo {
			return nil, os.ErrPermission
		}
		return s.taskPanel(w, r, a)
	}
	ctx := r.Context()
	view := addOnView{Releases: addon.Releases(), Demo: s.demo}
	if r.Method == "GET" {
		if s.demo {
			return view, nil
		}
		if view.Operation = s.autoTask.current(); view.Operation != nil {
			return view, nil
		}
		st, e := s.taskControl(ctx, "status", "")
		view.Status = st
		if e == nil && remoteLease(r) == nil {
			s.taskView(&view, a)
			if st.Running {
				view.Usage, _ = addon.VolumeUsage(ctx)
			}
		}
		return view, e
	}
	if s.demo {
		return nil, os.ErrPermission
	}
	if a.Scope != "" || remoteLease(r) != nil {
		return nil, os.ErrPermission
	}
	var in componentInput
	upload := r.Method == "PUT"
	if upload {
		if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/octet-stream" {
			return nil, addon.ErrRequest
		}
		in.Action = "install"
		in.Version = r.Header.Get("X-Addon-Version")
		in.Token = r.Header.Get("X-Addon-Revision")
	} else if err := input(w, r, &in); err != nil {
		return nil, err
	}
	if !secure.Hex(in.Token, 32) {
		return nil, addon.ErrRequest
	}
	switch in.Action {
	case "grant", "browse", "import", "export", "tasks":
		if in.Version != "" {
			return nil, addon.ErrRequest
		}
		if !s.autoTask.begin("组件权限与目录操作", 0) {
			return nil, addon.ErrBusy
		}
		defer s.autoTask.end()
		return s.componentAction(r, a, in)
	case "purge", "rollback", "snapshot":
		if !in.Accept {
			return nil, addon.ErrRequest
		}
	}
	name := map[string]string{"install": "安装", "start": "启动", "stop": "停止", "uninstall": "卸载", "enable": "开启自启", "disable": "关闭自启", "purge": "清除数据", "snapshot": "创建还原点", "rollback": "恢复还原点"}[in.Action]
	if name == "" || in.Action != "install" && in.Version != "" {
		return nil, addon.ErrRequest
	}
	var release addon.Release
	if in.Action == "install" {
		v, err := addon.Select(in.Version)
		if err != nil {
			return nil, err
		}
		release = v
		if upload && r.ContentLength >= 0 && r.ContentLength != v.Bytes {
			return nil, addon.ErrDigest
		}
	}
	if !s.autoTask.begin(name, release.Bytes) {
		return nil, addon.ErrBusy
	}
	defer s.autoTask.end()
	if e := s.alive(a); e != nil {
		return nil, e
	}
	var e error
	if in.Action == "install" {
		view.Status, e = s.installTask(w, r, a, release, in.Token, upload)
	} else {
		view.Status, e = s.taskControl(ctx, in.Action, in.Token)
	}
	if e == nil && (in.Action == "uninstall" || in.Action == "purge" || in.Action == "rollback") {
		e = s.releaseGrants(model.TaskService)
	}
	if e == nil {
		s.taskView(&view, a)
	}
	s.audit.result(a.User, ip(r), "AutoTask · "+name, release.Version, e)
	return view, e
}
func (s *Server) installTask(w http.ResponseWriter, r *http.Request, a session, v addon.Release, token string, upload bool) (*addon.Status, error) {
	installer, ok := s.host.(addon.Installer)
	if !ok {
		return nil, addon.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Minute)
	defer cancel()
	reject := func(issue error) (*addon.Status, error) {
		// A local administrator can already be sending a full HTTP/1
		// upload when the pool goes offline. An unread large body causes
		// some clients to see only a reset. Drain one known-size release
		// with a short absolute deadline, without decoding or saving it.
		if upload && r.ProtoMajor == 1 && r.ContentLength == v.Bytes && r.Header.Get("Expect") == "" {
			c := http.NewResponseController(w)
			if c.SetReadDeadline(time.Now().Add(20*time.Second)) == nil {
				_, _ = io.CopyN(io.Discard, r.Body, v.Bytes)
				_ = c.SetReadDeadline(time.Time{})
			}
		}
		return nil, issue
	}
	before, e := s.taskControl(ctx, "status", "")
	if e != nil {
		return reject(e)
	}
	if !secure.Same(token, before.Token) {
		return reject(errors.New("组件状态或数据位置已更新，请刷新后重试"))
	}
	if before.StorageError {
		if before.Warning != "" {
			return reject(errors.New(before.Warning))
		}
		return reject(errors.New("专用数据盘不可用，请检查存储池和数据位置"))
	}
	if before.Version != "" && before.Version != v.Version {
		return reject(errors.New("请先备份任务并卸载已有版本"))
	}
	var b []byte
	if upload {
		s.autoTask.phase("接收并核对离线包")
		b, e = addon.DecodeArchive(v.Version, http.MaxBytesReader(w, r.Body, v.Bytes+1), s.autoTask.loaded)
	} else {
		s.autoTask.phase("下载并核对发行包")
		profile, err := s.watchNetwork(ctx, cancel)
		if err != nil {
			return nil, err
		}
		b, e = addon.Download(ctx, profile.For(netcfg.Addons), v.Version, s.autoTask.loaded)
	}
	if e != nil {
		return nil, e
	}
	if e = s.alive(a); e != nil {
		return nil, e
	}
	s.autoTask.phase("校验程序并启动隔离服务")
	st, e := installer.InstallAutoTask(ctx, v.Version, token, bytes.NewReader(b))
	return &st, e
}

func (s *Server) taskPanel(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	select {
	case s.autoTask.calls <- struct{}{}:
		defer func() { <-s.autoTask.calls }()
	default:
		return nil, addon.ErrBusy
	}
	if r.URL.Path == addOnPath+"/frame" {
		return nil, s.taskFrame(w, r, a)
	}
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return nil, addon.ErrRequest
	}
	var v addon.Request
	if secure.Decode(http.MaxBytesReader(w, r.Body, addon.EnvelopeLimit), &v) != nil {
		return nil, addon.ErrRequest
	}
	route, e := v.Route()
	if e != nil {
		return nil, e
	}
	if e = s.alive(a); e != nil {
		return nil, e
	}
	out, e := addon.Relay(r.Context(), v)
	if v.Method != "GET" {
		s.audit.record(a.User, ip(r), "AutoTask · 面板操作", route, e == nil && out.Status < 400)
	}
	if e != nil {
		return nil, e
	}
	if e = s.alive(a); e != nil {
		return nil, e
	}
	return out, nil
}
