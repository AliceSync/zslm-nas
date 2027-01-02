// Package web serves the desktop and a same-origin, session-authenticated API.
// Browser APIs, the WebDAV endpoint and the worker broker share a single vault.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/console"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/loginguard"
	"github.com/AliceSync/zslm-nas/internal/media"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/notify"
	"github.com/AliceSync/zslm-nas/internal/plugin"
	"github.com/AliceSync/zslm-nas/internal/ports"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
	"github.com/AliceSync/zslm-nas/internal/vault"
	"github.com/AliceSync/zslm-nas/internal/version"
)

const Version = version.Number

// Only include active desktop modules. Experimental store code stays in
// the source tree and is not served by a NAS installation.
//
//go:embed static/*.html static/*.css static/*.svg static/*.png
//go:embed static/docker.js static/shop.js static/grants.js static/autotask.js static/accounts.js static/appliance.js static/chunks.js static/console.js static/controls.js static/core.js static/desktop.js
//go:embed static/transfers.js static/file-jobs.js static/firewall.js static/files.js static/folder-access.js static/icons.js static/logs.js static/network.js static/memory.js static/overview.js static/ports.js
//go:embed static/feature-packages.js static/package-ui.js static/pages.js static/placement.js static/program.js static/profile.js static/quota.js static/recovery.js static/protection.js static/reboot.js static/remote.js static/rfb-input.js
//go:embed static/shares.js static/shortcuts.js static/storage-members.js static/storage.js static/system.js static/theme.js static/ups.js static/virtual.js static/vm-networks.js
var desktop embed.FS

// Extra components may handle otherwise unknown routes after the normal
// session and CSRF checks. No initializer is exported or enabled in a NAS
// release. The offline suite exercises lifecycle and resource revocation.
type component interface {
	handles(string) bool
	request(http.ResponseWriter, *http.Request, session) (any, error)
	busy() bool
	checkVolume(string) error
	revoke(string)
	alerts() []alert
	close()
}
type Config struct {
	testComponent      func(context.Context, *Server) component
	SFTP               *SFTPSocket
	WorkersUnavailable bool
	LinkUnavailable    bool
	Notifications      notify.Transport
	Ports              *ports.Manager
	Link               *link.Socket
	Ingress            string
	Managed            bool
	Dir                string
	Volumes            string
	Host               host.API
	Demo               bool
	Workers            map[string]int
	TLS                *secure.WebTLS
	VolumeIdentity     func(string, *os.File) (string, error)
	VolumeRevision     func() int64
}
type Server struct {
	shop           shopFront
	autoTask       addOnState
	extra          component
	exportMu       sync.Mutex
	sftp           fileGateway
	offline        availability
	inbox          *notify.Center
	codes          challengeBook
	images         chan struct{}
	ports          *ports.Manager
	entranceMu     sync.Mutex
	announced      ports.Bindings
	relay          *gateway
	maintenance    maintenanceAlerts
	shareAlerts    maintenanceAlerts
	releases       releases
	loops          sync.WaitGroup
	powerGate      sync.Mutex
	writeGate      sync.RWMutex
	stopping       bool
	reboot         rebootWatch
	guard          *loginguard.Guard
	media          *media.Controller
	volumeMu       sync.RWMutex
	volumeRevision func() int64
	ioGate         volumeIO
	fileQueue      fileQueue
	networkMu      sync.RWMutex
	networkChanged chan struct{}
	systemMu       sync.Mutex
	setupMu        sync.Mutex
	shortcuts      sync.Map // user -> *shortcutBook
	managed        bool
	dir            string
	demo           bool
	host           host.API
	store          *model.Store
	files          *vault.FS
	uploads        *vault.Uploads
	audit          audit
	auth           auth
	hub            console.Hub
	plugins        *plugin.Broker
	metrics        metrics
	health         healthCache
	webTLS         *secure.WebTLS
	otpTag         string
	static         http.Handler
	cancel         context.CancelFunc
}

func New(cfg Config) (*Server, error) {
	if cfg.Host == nil || cfg.Dir == "" || cfg.Volumes == "" {
		return nil, errors.New("缺少主机代理、状态目录或卷根目录")
	}
	if e := os.MkdirAll(cfg.Dir, 0700); e != nil {
		return nil, e
	}
	s := &Server{networkChanged: make(chan struct{}), autoTask: addOnState{calls: make(chan struct{}, 5)}, ports: cfg.Ports, managed: cfg.Managed, dir: cfg.Dir, demo: cfg.Demo, host: cfg.Host, webTLS: cfg.TLS}
	// Distinguish the same account name on different devices. This is
	// only an authenticator label. Certificate renewal cannot change a key.
	if cfg.TLS != nil {
		s.otpTag = "@" + cfg.TLS.Status().Fingerprint[:8]
	}
	var e error
	s.store, e = model.Open(filepath.Join(s.dir, "policy.json"))
	if e != nil {
		return nil, e
	}
	s.sftp = fileGateway{writers: make(chan struct{}, 4), tickets: make(map[string]shareTicket), sessions: make(map[net.Conn]*fileSession)}
	s.reboot.load(s.dir)
	s.guard = loginguard.Open(s.dir)
	s.files = vault.NewManaged(cfg.Volumes, s.store, cfg.VolumeIdentity)
	s.volumeRevision = cfg.VolumeRevision
	s.uploads = vault.NewUploads(s.files)
	s.audit.file = filepath.Join(cfg.Dir, "audit.jsonl")
	if e = s.audit.load(); e != nil {
		s.warn("审计记录无法完整读取", "请核对 audit.jsonl 文件类型、权限与磁盘空间，部分新活动可能仅在内存中可见。", "events", e)
	}
	s.shop.running = map[string]context.CancelFunc{}
	if cfg.Demo {
		s.shop.service = shop.NewDemo()
	} else if h, ok := cfg.Host.(shop.Transport); ok {
		s.shop.service = h
	}
	s.auth.init()
	s.images = make(chan struct{}, 2)
	if e = s.initInbox(cfg.Notifications); e != nil {
		if s.inbox.HasProfiles() {
			s.warn("通知历史已转为临时记录", "请检查 notifications/history.json。历史队列未重放，当前通知只保存在内存。", "settings", e)
		} else {
			s.warn("邮件与推送已暂停", "请核对通知密钥与加密账户配置。邮件验证仍为必需，未关闭任何账户的二步验证。", "settings", e)
		}
	}
	if cfg.Demo {
		if e = s.seed(cfg.Volumes); e != nil {
			return nil, e
		}
	}
	if s.store.MissingPreference() {
		s.warn("首选存储池已失效", "已忽略未登记的首选位置，请核对存储池后重新选择。账户和目录权限保持不变。", "storage", nil)
	}
	if cfg.WorkersUnavailable {
		s.WorkerFailure(errToolsOffline)
	} else {
		s.plugins, e = plugin.New(filepath.Join(cfg.Dir, "reports"), s.files, s.store, cfg.Host, cfg.Demo, cfg.Workers, func(user, id, target string, ok bool) {
			s.audit.record(user, "local", "存储工具扫描 · "+id, target, ok)
		})
		if e != nil {
			s.WorkerFailure(e)
		}
	}
	static, e := fs.Sub(desktop, "static")
	if e != nil {
		return nil, e
	}
	s.static = http.FileServerFS(static)
	s.loadReleases()
	s.refreshHomes()
	s.metrics.init(s.demo)
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.fileQueue.init(ctx)
	if err := s.openFileJournal(); err != nil {
		s.fileQueue.journal = ""
		s.warn("后台文件任务已暂停", "请核对 file-jobs-active.json 的格式、权限与系统可用空间。文件浏览和下载仍可用。", "events", err)
	}
	if cfg.testComponent != nil {
		s.extra = cfg.testComponent(ctx, s)
	}
	if cfg.Managed && !cfg.Demo {
		if err := s.startComponentGate(ctx); err != nil {
			s.warn("附加组件出口已禁用", "请检查组件服务用户与本机通信目录。", "system", err)
		}
		if cfg.SFTP == nil {
			s.warn("SFTP 组件未就绪", "请检查专用服务身份，管理 SSH 不受影响。", "shares", os.ErrPermission)
		} else if err := s.startSFTP(ctx, *cfg.SFTP); err != nil {
			s.warn("SFTP 接口不可用", "请检查独立服务与通信目录。", "shares", err)
		}
	}
	if cfg.LinkUnavailable {
		s.warn("云服务已暂停", "请检查 zslm-nas-link 服务账户，局域网登录仍可用。", "system", os.ErrPermission)
	}
	if cfg.Link != nil && !cfg.LinkUnavailable && !cfg.Demo {
		if err := s.startGateway(ctx, *cfg.Link, cfg.Ingress); err != nil {
			s.warn("云服务已暂停", "无法建立独立的转发接口，请检查云服务通信配置。", "system", err)
		}
	}
	s.media = media.New(s.store, s.files, s.demo)
	s.audit.system("web", "管理服务启动", "版本 "+Version+" · 构建 "+version.Current().ID, "", true)
	s.loops.Go(func() { s.media.Watch(ctx) })
	s.loops.Go(func() { s.monitor(ctx) })
	if s.shop.service != nil && !s.demo {
		s.loops.Go(func() { s.shopTimer(ctx) })
	}
	s.loops.Go(func() { s.inbox.Run(ctx) })
	s.loops.Go(func() { s.watchAlerts(ctx) })
	if cfg.Managed && !cfg.Demo {
		s.loops.Go(func() { s.watchMaintenance(ctx) })
		s.loops.Go(func() { s.watchShares(ctx) })
	}
	return s, nil
}

// ConsoleName exposes only the public label set by the administrator.
// An unconfigured device uses the built-in ASCII banner.
func (s *Server) ConsoleName() string { return s.store.Snapshot().SystemName }

func (s *Server) Broker() *plugin.Broker { return s.plugins }
func (s *Server) Close() {
	s.cancel()
	s.fileQueue.close()
	s.loops.Wait()
	if s.extra != nil {
		s.extra.close()
	}
	s.media.Close()
	s.uploads.Sweep(func(string) bool { return false })
	s.hub.Sweep(func(string) bool { return false })
	s.audit.system("web", "管理服务关闭", "", "", true)
}

func (s *Server) seed(volumes string) error {
	if len(s.store.Snapshot().Users) > 0 {
		return errors.New("演示模式必须使用独立的空目录")
	}
	pass, e := secure.NewPassword(secure.Random(24))
	if e != nil {
		return e
	}
	if e = s.store.Update(func(d *model.State) error {
		d.HomePool = "ocean"
		d.PoolUsers = map[string][]string{"ocean": {demoUser}, "pearl": {demoUser}}
		d.Users[demoUser] = model.Account{Role: "admin", Password: pass, Revision: 1}
		d.Groups = []string{"family", "studio"}
		d.Rules = []model.Rule{{Path: "/ocean", Subject: "group:family", Allow: model.Read | model.Browse}}
		return nil
	}); e != nil {
		return e
	}
	for _, dir := range []string{"pearl/data/system", "pearl/data/user/alice", "pearl/data/下载", "pearl/data/安装镜像", "pearl/data/报告", "ocean/data/system", "ocean/data/user/alice", "ocean/data/影像馆", "ocean/data/文档", "ocean/data/音乐", "ocean/data/项目资料"} {
		if e = os.MkdirAll(filepath.Join(volumes, dir), 0700); e != nil {
			return e
		}
	}
	wall, e := desktop.ReadFile("static/coast.png")
	if e != nil {
		return e
	}
	for name, b := range map[string][]byte{
		"ocean/data/影像馆/作死Nas · 夏日.png":      wall,
		"ocean/data/user/alice/相册清单.txt":     []byte("海岸 · 夏日\n"),
		"ocean/data/user/alice/相册清单（副本）.txt": []byte("海岸 · 夏日\n"),
		"ocean/data/文档/使用说明.txt":             []byte("欢迎来到 作死Nas。\n\n这是本机临时演示。文件操作在独立目录中真实执行。\n演示数据将在程序退出时清理。请勿存入重要资料。\n"),
		"ocean/data/项目资料/归档计划.md":            []byte("# 归档计划\n\n- 核对文件摘要\n- 验证离线备份\n- 做一次恢复演练\n"),
		"ocean/data/文档/归档计划（副本）.md":          []byte("# 归档计划\n\n- 核对文件摘要\n- 验证离线备份\n- 做一次恢复演练\n"),
		"ocean/data/欢迎使用.txt":                []byte("作死Nas\n打开底部程序坞，开始探索你的私有存储。\n"),
	} {
		if e = os.WriteFile(filepath.Join(volumes, name), b, 0600); e != nil {
			return e
		}
	}
	s.audit.record("system", "local", "演示环境已启动", "zslm-nas", true)
	return nil
}

func input(w http.ResponseWriter, r *http.Request, v any) error {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return errors.New("请使用 application/json")
	}
	if e := secure.Decode(http.MaxBytesReader(w, r.Body, 64<<10), v); e != nil {
		return errors.New("请求格式不正确或内容过大")
	}
	return nil
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func status(e error) (int, string) {
	switch {
	case errors.Is(e, errDAVPrecondition):
		return http.StatusPreconditionFailed, e.Error()
	case errors.Is(e, errDAVProperties):
		return http.StatusUnsupportedMediaType, e.Error()
	case errors.Is(e, errExpired), errors.Is(e, errAuth):
		return 401, e.Error()
	case errors.Is(e, loginguard.ErrDenied):
		return 403, e.Error()
	case errors.Is(e, loginguard.ErrPolicy):
		return 503, e.Error()
	case errors.Is(e, loginguard.ErrCaptcha):
		return 400, e.Error()
	case errors.Is(e, errSlow), errors.Is(e, loginguard.ErrBusy), errors.Is(e, loginguard.ErrBlocked):
		return 429, e.Error()
	case errors.Is(e, addon.ErrBusy):
		return 429, e.Error()
	case errors.Is(e, addon.ErrUnavailable):
		return 503, e.Error()
	case errors.Is(e, host.ErrPowerUnconfirmed):
		return http.StatusGatewayTimeout, host.ErrPowerUnconfirmed.Error()
	case errors.Is(e, host.ErrUnavailable):
		return http.StatusServiceUnavailable, host.ErrUnavailable.Error()
	case errors.Is(e, os.ErrPermission), errors.Is(e, vault.ErrUnsafe), errors.Is(e, syscall.ELOOP), errors.Is(e, syscall.EXDEV):
		return 403, "权限不足或路径不安全"
	case errors.Is(e, os.ErrNotExist):
		return 404, "文件、资源或系统组件不存在"
	case errors.Is(e, model.ErrClaimed):
		return 409, e.Error()
	case errors.Is(e, os.ErrExist), errors.Is(e, syscall.ENOTEMPTY):
		return 409, "同名目标已存在"
	case errors.Is(e, vault.ErrChanged), errors.Is(e, vault.ErrPolicy):
		return 409, e.Error()
	case errors.Is(e, vault.ErrQuota):
		return 507, vault.ErrQuota.Error()
	case errors.Is(e, vault.ErrSpace), errors.Is(e, syscall.ENOSPC):
		return 507, "可用空间不足"
	case errors.Is(e, vault.ErrBusy), errors.Is(e, vault.ErrPurgeBusy):
		return 409, e.Error()
	case errors.Is(e, vault.ErrLimit):
		return 413, e.Error()
	case errors.Is(e, context.DeadlineExceeded):
		return 504, "操作超时，请刷新并核对当前状态"
	}
	var pe *os.PathError
	if errors.As(e, &pe) {
		return 400, "文件系统操作失败"
	}
	return 400, e.Error()
}
func fail(w http.ResponseWriter, e error) {
	n, msg := status(e)
	respond(w, n, map[string]string{"error": msg})
}

func (s *Server) allowed(r *http.Request) bool {
	if s.demo {
		addr, err := netip.ParseAddr(ip(r))
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		h, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			h = r.Host
		}
		if !addr.IsLoopback() || h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return false
		}
	} else if r.TLS == nil {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" && !(r.Method == "GET" && r.URL.Path == "/" && r.Header.Get("Sec-Fetch-Mode") == "navigate") {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		scheme := "https://"
		if s.demo {
			scheme = "http://"
		}
		if !strings.EqualFold(origin, scheme+r.Host) {
			return false
		}
	}
	return true
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	if lease := remoteLease(r); lease != nil && !s.checkRemote(w, r, lease) {
		return
	}
	if !s.allowed(r) {
		fail(w, os.ErrPermission)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" && r.Method != "PROPFIND" && r.Method != "OPTIONS" && r.URL.Path != "/api/power" {
		if !s.writeGate.TryRLock() {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "系统正在检查关机条件，请稍后再试"})
			return
		}
		defer s.writeGate.RUnlock()
		if s.stopping {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "系统即将停止"})
			return
		}
	}
	if r.URL.Path == "/dav" || strings.HasPrefix(r.URL.Path, "/dav/") {
		s.dav(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "method", 405)
			return
		}
		if r.URL.Path != "/" && strings.Contains(r.URL.Path[1:], "/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/coast.png" {
			h.Set("Cache-Control", "private, max-age=86400")
		}
		s.static.ServeHTTP(w, r)
		return
	}
	result, err := s.route(w, r)
	if err != nil {
		fail(w, err)
		return
	}
	if result != nil {
		respond(w, 200, result)
	}
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) (any, error) {
	method, p := r.Method, r.URL.Path
	change := method != "GET" && method != "HEAD"
	if change && r.Header.Get("X-ZSLM-NAS") != "1" {
		return nil, os.ErrPermission
	}
	if method == "GET" && p == "/api/reboot-status" {
		return s.reboot.check(r.Header.Get("X-ZSLM-Reboot"))
	}
	if method == "GET" && p == "/api/login-challenge" {
		if !s.auth.allow("challenge:"+ip(r), 60) {
			return nil, errSlow
		}
		return s.guard.NewChallenge(ip(r), remoteScope(r))
	}
	if method == "GET" && p == "/api/session" {
		a, _ := s.current(r, false)
		return s.identity(r, a), nil
	}
	if method == "POST" && (p == "/api/login" || p == "/api/setup") {
		return s.login(w, r)
	}
	a, ok := s.current(r, r.Header.Get("X-Background") != "1")
	if !ok {
		return nil, errExpired
	}
	if change && !secure.Same(a.CSRF, r.Header.Get("X-CSRF-Token")) {
		return nil, os.ErrPermission
	}
	switch method + " " + p {
	case "GET /api/shop", "POST /api/shop", "PUT /api/shop":
		return s.shopAPI(w, r, a)
	case "GET /api/login-protection", "POST /api/login-protection":
		return s.loginProtection(w, r, a)
	case "GET /api/ping":
		return success, nil
	case "POST /api/logout":
		s.logout(w, a)
		s.audit.record(a.User, ip(r), "注销", "", true)
		return success, nil
	case "GET /api/notifications", "POST /api/notifications":
		return s.notifications(w, r, a)
	case "GET /api/sftp", "POST /api/sftp":
		return s.shareAPI(w, r, a)
	case "GET /api/shortcuts", "POST /api/shortcuts":
		return s.shortcutAPI(w, r, a)
	case "GET /api/theme", "PUT /api/theme", "DELETE /api/theme", "POST /api/theme/preview":
		out, err := s.themeAPI(w, r, a)
		if change && p == "/api/theme" {
			action := "保存主题"
			if method == "DELETE" {
				action = "重置主题"
			}
			s.audit.result(a.User, ip(r), "个人设置 · "+action, "桌面外观", err)
		}
		return out, err
	case "GET /api/avatar", "PUT /api/avatar", "DELETE /api/avatar":
		out, err := s.avatarAPI(w, r, a)
		if change {
			s.audit.result(a.User, ip(r), "个人头像", method, err)
		}
		return out, err
	case "POST /api/account":
		return s.account(w, r, a)
	case "GET /api/overview":
		volumes, e := s.files.List(a.User, "/")
		if e != nil {
			return nil, e
		}
		d := s.store.Snapshot()
		home := d.Home(a.User)
		_, limit := d.Capacity(home)
		result := map[string]any{"homes": s.files.VisibleHomes(a.User), "home": home, "quota": limit, "volumes": volumes, "host": d.DeviceName(), "events": s.audit.list(a.User, a.Admin, 8)}
		names := map[string]string{}
		if h, offline := s.health.snapshot(r.Context(), s.host); !offline {
			for _, v := range h.Volumes {
				if v.DisplayName != "" && (a.Admin || d.HasHome(v.Name, a.User) || d.Can(a.User, "/"+v.Name, model.Browse)) && s.files.Registered(v.Name, v.RegistrationID()) {
					names[v.Name] = v.DisplayName
				}
			}
		}
		result["poolNames"] = names
		if tag := s.shortcutTag(a); tag != "" {
			result["shortcutTag"] = tag
		}
		result["inbox"], result["unread"] = s.inbox.Inbox(a.User, a.Admin, 40)
		if a.Admin {
			result["alerts"] = s.notices(r.Context(), volumes, a.User)
		}
		if a.Admin {
			result["hostname"] = s.metrics.hostname
			result["history"] = s.metrics.series()
			result["system"] = s.metrics.system
			result["cores"] = s.metrics.cores
		}
		if rows := s.metrics.series(); len(rows) > 0 {
			now := rows[len(rows)-1]
			memory := 0.0
			if now.RAM > 0 {
				memory = float64(now.Used) / float64(now.RAM) * 100
			}
			result["activity"] = map[string]any{"cpu": now.CPU, "memory": memory, "load": now.Load, "rx": now.Rx, "tx": now.Tx}
		}
		return result, nil
	case "GET /api/quota":
		target := r.URL.Query().Get("user")
		if target == "" {
			target = a.User
		}
		if !a.Admin && target != a.User {
			return nil, os.ErrPermission
		}
		d := s.store.Snapshot()
		home := d.Home(target)
		if r.URL.Query().Get("view") == "pools" {
			return map[string]any{"home": home, "homes": d.Homes(target), "limits": d.Limits(target), "revision": d.Revision}, nil
		}
		if pool := r.URL.Query().Get("pool"); pool != "" {
			if !d.HasHome(pool, target) {
				return nil, os.ErrNotExist
			}
			home = model.HomePath(pool, target)
		}
		used, reserved, err := s.files.UsageAt(r.Context(), home)
		if err != nil {
			return nil, err
		}
		if s.store.Snapshot() != d {
			return nil, vault.ErrChanged
		}
		_, limit := d.Capacity(home)
		return map[string]any{"home": home, "quota": limit, "used": used, "reserved": reserved}, nil
	case "GET /api/logs":
		switch r.URL.Query().Get("view") {
		case "", "user":
			return s.audit.logbook(a.User, a.Admin, false), nil
		case "system":
			if a.Admin {
				return s.systemLog(r.Context(), a.User), nil
			}
		case "sources":
			if a.Admin {
				return host.JournalUnits(), nil
			}
		}
		return nil, os.ErrPermission
	case "GET /api/homes":
		return s.personalListing(r, a)
	case "GET /api/file-jobs", "POST /api/file-jobs":
		return s.fileJobAPI(w, r, a)
	case "GET /api/activity":
		return s.recentFiles(a.User), nil
	case "GET /api/events":
		return s.audit.list(a.User, a.Admin, 500), nil
	case "GET /api/plugins", "POST /api/plugins", "GET /api/report":
		if s.offline.workersDown.Load() || s.plugins == nil {
			return nil, errToolsOffline
		}
		if p == "/api/report" {
			q := r.URL.Query()
			if q.Get("view") == "page" {
				offset, e := strconv.Atoi(q.Get("offset"))
				if e != nil {
					return nil, os.ErrInvalid
				}
				return s.plugins.Page(r.Context(), a.User, q.Get("id"), q.Get("scan"), q.Get("q"), q.Get("flag"), offset)
			}
			return s.plugins.Export(r.Context(), a.User, q.Get("id"), q.Get("scan"))
		}
		if method == "GET" {
			if r.URL.Query().Get("view") == "folders" {
				q := r.URL.Query()
				dir := q.Get("path")
				st := s.store.Snapshot()
				if !st.ScanOwned(a.User, dir) {
					return nil, os.ErrPermission
				}
				page, e := s.files.PickPage(r.Context(), "personal:"+a.User, dir, q.Get("cursor"), 150, "dir", q.Get("q"))
				if e != nil {
					return nil, e
				}
				// Recheck ownership for each candidate. A readable share is
				// not necessarily owned by the account using this picker.
				items := page.Items[:0]
				for _, v := range page.Items {
					if st.ScanOwned(a.User, v.Path) {
						items = append(items, v)
					}
				}
				page.Items = items
				if s.store.Snapshot() != st {
					return nil, vault.ErrChanged
				}
				return page, nil
			}
			rows := s.plugins.Status(a.User)
			if r.URL.Query().Get("view") == "compact" {
				var roots []string
				for i := range rows {
					roots = rows[i].Homes
					rows[i].Homes = nil
				}
				tag := secure.Digest(strings.Join(roots, "\x00"))
				out := map[string]any{"tools": rows, "tag": tag}
				if tag != r.URL.Query().Get("tag") {
					out["roots"] = roots
				}
				return out, nil
			}
			return rows, nil
		}
		return s.configure(w, r, a)
	case "GET /api/uploads", "POST /api/uploads", "PUT /api/uploads":
		return s.uploadAPI(w, r, a)
	case "GET /api/files", "GET /api/trash", "POST /api/files", "PUT /api/files", "GET /api/search", "GET /api/content", "HEAD /api/content", "GET /api/archive", "GET /api/stat":
		return s.fileAPI(w, r, a)
	}
	if s.extra != nil && s.extra.handles(p) {
		return s.extra.request(w, r, a)
	}
	if !a.Admin {
		return nil, os.ErrPermission
	}
	switch method + " " + p {
	case "GET /api/addons/autotask", "POST /api/addons/autotask", "PUT /api/addons/autotask", "GET /api/addons/autotask/frame", "POST /api/addons/autotask/request":
		return s.autoTaskAPI(w, r, a)
	case "GET /api/shares", "POST /api/shares":
		return s.sharesAPI(w, r, a)
	case "POST /api/device":
		var in struct {
			Name string `json:"name"`
		}
		if err := input(w, r, &in); err != nil {
			return nil, err
		}
		if err := s.alive(a); err != nil {
			return nil, err
		}
		name := strings.TrimSpace(in.Name)
		if name == "" {
			return nil, errors.New("请输入系统名称")
		}
		err := s.store.Update(func(d *model.State) error {
			if u := d.Users[a.User]; u.Role != "admin" || u.Disabled || u.Revision != a.Revision {
				return os.ErrPermission
			}
			d.SystemName = name
			return nil
		})
		if err == nil {
			s.audit.record(a.User, ip(r), "系统 · 修改名称", name, true)
		} else {
			s.audit.record(a.User, ip(r), "系统 · 修改名称", "", false)
		}
		return map[string]string{"name": s.store.Snapshot().DeviceName()}, err
	case "GET /api/entrance", "POST /api/entrance":
		return s.entranceAPI(w, r, a)
	case "GET /api/remote", "POST /api/remote":
		return s.remoteAPI(w, r, a)
	case "GET /api/media", "POST /api/media":
		return s.mediaAPI(w, r, a)
	case "POST /api/power":
		return s.power(w, r, a)
	case "GET /api/program", "PUT /api/program", "POST /api/program":
		return s.programAPI(w, r, a)
	case "GET /api/release", "POST /api/release":
		return s.releaseAPI(w, r, a)
	case "GET /api/system", "POST /api/system":
		return s.systemAPI(w, r, a)
	case "GET /api/folder-access", "POST /api/folder-access":
		return s.folderAccess(w, r, a)
	case "GET /api/access":
		return s.access(r)
	case "POST /api/policy", "GET /api/policy":
		return s.policy(w, r, a)
	case "POST /api/host", "GET /api/host":
		return s.hostAPI(w, r, a)
	case "POST /api/install":
		return s.installVM(w, r, a)
	case "POST /api/console", "GET /api/stream", "POST /api/input", "POST /api/disconnect":
		return s.consoleAPI(w, r, a)
	}
	return nil, os.ErrNotExist
}

var success = map[string]bool{"ok": true}

func (s *Server) hostAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if r.Method == "GET" {
		q := r.URL.Query()
		req := host.Request{Op: q.Get("op"), Name: q.Get("name")}
		switch req.Op {
		case "firewall", "interfaces", "ups", "swap", "docker":
			if !s.managed || a.Scope != "" || remoteLease(r) != nil {
				return nil, os.ErrPermission
			}
			return s.host.Do(r.Context(), req)
		case "fs-result", "recovery-status":
			req.Owner = a.ID
			return s.host.Do(r.Context(), req)
		case "inventory", "monitor":
			reply, err := s.host.Do(r.Context(), req)
			if err == nil {
				s.reconcileInventory(&reply)
			}
			return reply, err
		case "services", "smart", "logs", "vms", "vm-network", "vm-networks":
			return s.host.Do(r.Context(), req)
		default:
			return nil, os.ErrPermission
		}
	}
	var in struct {
		Request  host.Request `json:"request"`
		Password string       `json:"password"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	v := in.Request
	if v.System != nil || v.Exports != nil || v.Docker != nil && v.Op != "docker" {
		return nil, os.ErrPermission
	}
	switch v.Op {
	case "swap", "docker":
		if !s.managed || a.Scope != "" || remoteLease(r) != nil || v.Action == "" {
			return nil, os.ErrPermission
		}
		if err := s.alive(a); err != nil {
			return nil, err
		}
	case "ups":
		if !s.managed || a.Scope != "" || remoteLease(r) != nil || v.Action != "save" || v.UPS == nil {
			return nil, os.ErrPermission
		}
		if err := s.alive(a); err != nil {
			return nil, err
		}
	case "interfaces":
		if !s.managed || a.Scope != "" || remoteLease(r) != nil || v.Action != "try" && v.Action != "keep" && v.Action != "restore" {
			return nil, os.ErrPermission
		}
		if err := s.alive(a); err != nil {
			return nil, err
		}
		addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
		if !ok && !s.demo {
			return nil, os.ErrPermission
		}
		v.Local = ""
		if ok {
			v.Local = addr.IP.String()
		}
	case "firewall":
		if !s.managed || a.Scope != "" || remoteLease(r) != nil || !(v.Action == "save" && v.Firewall != nil || (v.Action == "keep" || v.Action == "restore") && v.Firewall == nil) {
			return nil, os.ErrPermission
		}
		if err := s.alive(a); err != nil {
			return nil, err
		}
	case "fs-check", "recovery-open", "recovery-check", "replace-plan", "app-storage", "pool-label", "plan", "reclaim-plan", "delete-plan", "destroy-plan", "discover", "adopt", "unmount", "force-unmount", "force-unmount-plan", "mount", "service", "vm", "vm-network", "smart-settings", "smart-scan", "disk-settings", "disk-test", "pool-maintenance":
		if err := s.alive(a); err != nil {
			return nil, err
		}
	case "fs-repair", "replace", "commit", "reclaim", "delete", "destroy":
		if e := s.confirm(a, in.Password); e != nil {
			s.audit.result(a.User, ip(r), "主机 · "+v.Op, "存储操作未授权", e)
			return nil, e
		}
	default:
		return nil, os.ErrPermission
	}
	v.Owner = a.ID
	target := strings.TrimSpace(v.Name + " " + v.Action)
	if v.Op == "replace" || v.Op == "replace-plan" {
		target = v.Name + " → " + strings.Join(v.Disks, ",")
	}
	if v.Op == "pool-label" {
		target = v.Name + " · " + v.DisplayName
	}
	if v.Op == "docker" && v.Docker != nil {
		d := v.Docker
		switch {
		case d.Create != nil:
			target = v.Action + " " + d.Create.Name
		case d.Repository != "":
			target = v.Action + " " + d.Registry + "/" + d.Repository + ":" + d.Tag
		default:
			target = v.Action + " " + d.ID
		}
	}
	if v.Op == "ups" {
		target = fmt.Sprintf("UPS · %s · 自动关机 %t", v.UPS.Mode, v.UPS.Shutdown)
	}
	if v.Op == "firewall" {
		target = "防火墙 " + v.Action
		if v.Firewall != nil {
			target = fmt.Sprintf("防火墙启用 %t · 入站 %s · 出站 %t %s · %d 条规则", v.Firewall.Enabled, v.Firewall.Default, v.Firewall.Output, v.Firewall.OutputDefault, len(v.Firewall.Rules))
		}
	}
	if v.Op == "reclaim" {
		target = "复用磁盘 " + v.Name + " " + strings.Join(v.Disks, ",") + " " + secure.Digest(v.Token)[:12]
	}
	if v.Op == "commit" {
		target = "创建存储池 " + secure.Digest(v.Token)[:12]
	}
	var out host.Reply
	var e error
	if v.Op == "reclaim" || v.Op == "reclaim-plan" || v.Op == "delete-plan" || v.Op == "delete" || v.Op == "destroy-plan" || v.Op == "destroy" || v.Op == "unmount" || v.Op == "force-unmount" || v.Op == "force-unmount-plan" || v.Op == "adopt" {
		s.volumeMu.Lock()
		defer s.volumeMu.Unlock()
		if s.extra != nil && v.Name != "" {
			e = s.extra.checkVolume(v.Name)
		}
		if e == nil {
			out, e = s.volumeChange(r.Context(), a, v)
		}
	} else {
		out, e = s.host.Do(r.Context(), v)
	}
	if v.Op == "fs-check" || v.Op == "fs-repair" || v.Op == "recovery-open" || v.Op == "replace" || v.Op == "recovery-check" || v.Op == "app-storage" || v.Op == "pool-label" || v.Op == "reclaim" || v.Op == "delete" || v.Op == "destroy" || v.Op == "adopt" || v.Op == "force-unmount" || v.Op == "unmount" || v.Op == "mount" || v.Op == "commit" || v.Op == "smart-settings" || v.Op == "smart-scan" || v.Op == "pool-maintenance" {
		s.health.invalidate()
	}
	if out.Plan != nil {
		target = out.Plan.Name + " " + strings.Join(v.Disks, ",") + " " + secure.Digest(out.Plan.Token)[:12]
	}
	if e == nil && (v.Op == "commit" || v.Op == "mount" || v.Op == "adopt") {
		s.refreshHomes()
	}
	s.audit.result(a.User, ip(r), "主机 · "+v.Op, target, e)
	return out, e
}

func (s *Server) installVM(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	var in struct {
		VM   host.VM `json:"vm"`
		Path string  `json:"path"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	f, v, e := s.files.Read(a.User, in.Path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if v.Size > host.MaxISO || !strings.HasSuffix(strings.ToLower(v.Name), ".iso") {
		return nil, errors.New("请选择 16 GiB 以内的 ISO 安装镜像")
	}
	in.VM.ISOSize = v.Size
	e = s.host.Install(r.Context(), in.VM, f)
	s.audit.result(a.User, ip(r), "安装虚拟机", in.VM.Name, e)
	return success, e
}
func (s *Server) configure(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	var in struct {
		Token    string  `json:"token"`
		ID       string  `json:"id"`
		Scan     string  `json:"scan"`
		Action   string  `json:"action"`
		Interval int     `json:"interval"`
		Confirm  string  `json:"confirm"`
		Subtree  *string `json:"subtree"`
		Reviewed bool    `json:"reviewed"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	s.systemMu.Lock()
	defer s.systemMu.Unlock()
	if _, ok := s.valid(a.ID, false); !ok {
		return nil, errExpired
	}
	var e error
	if (in.Action == "scope") != (in.Subtree != nil) || (in.Action != "scope" && in.Reviewed) || (in.Action == "scope" && in.Interval != 0) {
		return nil, os.ErrInvalid
	}
	if in.Action == "scope" {
		e = s.plugins.SetSubtree(r.Context(), a.User, in.ID, in.Token, *in.Subtree, in.Reviewed)
	} else if in.Action == "accept" && in.ID == "verify" {
		e = s.plugins.Accept(a.User, in.Scan)
	} else if in.Action == "clear" && in.Confirm != "CLEAR" {
		return nil, errors.New("请确认清除本人的报告、计划与基线")
	} else {
		e = s.plugins.Configure(r.Context(), a.User, in.ID, in.Action, in.Token, in.Interval)
	}
	op := map[string]string{"run": "开始扫描", "stop": "停止本次", "schedule": "扫描计划", "scope": "更改扫描范围", "accept": "采纳新基线", "clear": "清除个人记录"}[in.Action]
	if op == "" {
		op = "无效请求"
	}
	s.audit.result(a.User, ip(r), "存储工具 · "+op, storageToolName(in.ID), e)
	return success, e
}
func (s *Server) consoleAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	id := r.URL.Query().Get("id")
	switch r.URL.Path {
	case "/api/stream":
		return nil, s.hub.Read(r.Context(), a.ID, id, w)
	case "/api/input":
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if e != nil {
			return nil, e
		}
		var cols, rows int
		if size := r.URL.Query().Get("size"); size != "" {
			if _, e = fmt.Sscanf(size, "%dx%d", &cols, &rows); e != nil {
				return nil, e
			}
		}
		return success, s.hub.Send(a.ID, id, b, cols, rows)
	case "/api/disconnect":
		s.hub.Close(a.ID, id)
		return success, nil
	}
	var in struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		Cols int    `json:"cols"`
		Rows int    `json:"rows"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if e := s.alive(a); e != nil {
		return nil, e
	}
	var conn io.ReadWriteCloser
	var e error
	if lease := remoteLease(r); lease != nil {
		if in.Kind == "ssh" && !lease.policy.SSH || in.Kind == "vnc" && !lease.policy.VNC {
			return nil, os.ErrPermission
		}
	}
	switch in.Kind {
	case "ssh":
		if s.managed {
			current, err := s.osCall(r.Context(), "whoami", a.User)
			if err != nil {
				return nil, err
			}
			if !current.Activated || in.Name != "" && in.Name != current.SSH {
				return nil, os.ErrPermission
			}
			in.Name = current.SSH
		} else if !s.demo {
			return nil, errors.New("请先使用专用系统安装脚本启用管理员身份绑定")
		}
		if s.demo {
			conn = console.Demo()
		} else {
			conn, e = console.SSH(r.Context(), in.Name, in.Cols, in.Rows, func(pub string) error {
				s.systemMu.Lock()
				defer s.systemMu.Unlock()
				if err := s.alive(a); err != nil {
					return err
				}
				if in.Name != appliance.Login(a.User) || !a.Admin {
					return os.ErrPermission
				}
				_, err := s.system(r.Context(), appliance.Request{Action: "console-key", Key: pub, User: a.User})
				return err
			})
		}
	case "vnc":
		conn, e = s.host.Console(r.Context(), in.Name)
	default:
		return nil, os.ErrPermission
	}
	if e == nil {
		if err := s.alive(a); err != nil {
			conn.Close()
			return nil, err
		}
		id, e = s.hub.Add(a.ID, conn)
	}
	s.audit.record(a.User, ip(r), "控制台 · "+in.Kind, in.Name, e == nil)
	return map[string]string{"id": id}, e
}
