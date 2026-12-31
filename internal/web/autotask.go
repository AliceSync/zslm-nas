package web

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/secure"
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
	Releases  []addon.Release `json:"releases"`
	Status    *addon.Status   `json:"status,omitempty"`
	Operation *addOnProgress  `json:"operation,omitempty"`
	Demo      bool            `json:"demo"`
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
		return view, e
	}
	if s.demo {
		return nil, os.ErrPermission
	}
	var in struct {
		Version string `json:"version"`
		Action  string `json:"action"`
		Token   string `json:"token"`
	}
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
	name := map[string]string{"install": "安装", "start": "启动", "stop": "停止", "uninstall": "卸载"}[in.Action]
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
	before, e := s.taskControl(ctx, "status", "")
	if e != nil {
		return nil, e
	}
	if !secure.Same(token, before.Token) {
		return nil, errors.New("组件状态已更新，请刷新后重试")
	}
	if before.StorageError {
		return nil, errors.New("专用数据盘异常，请恢复备份")
	}
	if before.Version != "" && before.Version != v.Version {
		return nil, errors.New("请先备份任务并卸载已有版本")
	}
	var b []byte
	if upload {
		s.autoTask.phase("接收并核对离线包")
		b, e = addon.DecodeArchive(v.Version, http.MaxBytesReader(w, r.Body, v.Bytes+1), s.autoTask.loaded)
	} else {
		s.autoTask.phase("下载并核对发行包")
		profile, err := s.networkProfile(ctx)
		if err != nil {
			return nil, err
		}
		b, e = addon.Download(ctx, profile, v.Version, s.autoTask.loaded)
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
