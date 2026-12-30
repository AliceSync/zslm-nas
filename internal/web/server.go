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
	"strings"
	"sync"
	"syscall"

	"github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/console"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/loginguard"
	"github.com/AliceSync/zslm-nas/internal/media"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/notify"
	"github.com/AliceSync/zslm-nas/internal/plugin"
	"github.com/AliceSync/zslm-nas/internal/ports"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/transfer"
	"github.com/AliceSync/zslm-nas/internal/vault"
	"github.com/AliceSync/zslm-nas/internal/version"
)

const Version = version.Number

//go:embed static/*.html static/*.js static/*.css static/*.svg static/*.png
var desktop embed.FS

type Config struct {
	FetchUID           int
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
	CheckVolume        func(string, *os.File) error
}
type Server struct {
	sftp        fileGateway
	offline     availability
	inbox       *notify.Center
	codes       challengeBook
	images      chan struct{}
	ports       *ports.Manager
	relay       *gateway
	maintenance maintenanceAlerts
	releases    releases
	loops       sync.WaitGroup
	writeGate   sync.RWMutex
	stopping    bool
	reboot      rebootWatch
	guard       *loginguard.Guard
	media       *media.Controller
	marketMu    sync.RWMutex
	schedules   appSchedules
	networkMu   sync.Mutex
	systemMu    sync.Mutex
	setupMu     sync.Mutex
	managed     bool
	dir         string
	demo        bool
	host        host.API
	store       *model.Store
	files       *vault.FS
	uploads     *vault.Uploads
	audit       audit
	auth        auth
	hub         console.Hub
	plugins     *plugin.Broker
	downloads   *transfer.Queue
	metrics     metrics
	health      healthCache
	webTLS      *secure.WebTLS
	otpTag      string
	static      http.Handler
	cancel      context.CancelFunc
}

func New(cfg Config) (*Server, error) {
	if cfg.Host == nil || cfg.Dir == "" || cfg.Volumes == "" {
		return nil, errors.New("缺少主机代理、状态目录或卷根目录")
	}
	if e := os.MkdirAll(cfg.Dir, 0700); e != nil {
		return nil, e
	}
	s := &Server{ports: cfg.Ports, managed: cfg.Managed, dir: cfg.Dir, demo: cfg.Demo, host: cfg.Host, webTLS: cfg.TLS}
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
	s.files = vault.NewManaged(cfg.Volumes, s.store, cfg.CheckVolume)
	s.uploads = vault.NewUploads(s.files)
	s.audit.file = filepath.Join(cfg.Dir, "audit.jsonl")
	if e = s.audit.load(); e != nil {
		s.warn("审计记录无法完整读取", "请核对 audit.jsonl 文件类型、权限与磁盘空间，部分新活动可能仅在内存中可见。", "events", e)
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
	if cfg.WorkersUnavailable {
		s.WorkerFailure(errToolsOffline)
	} else {
		s.plugins, e = plugin.New(filepath.Join(cfg.Dir, "reports"), s.files, s.store, cfg.Host, cfg.Demo, cfg.Workers, func(id, target string, ok bool) {
			s.audit.record("plugin:"+id, "local", "插件扫描", target, ok)
		})
		if e != nil {
			s.WorkerFailure(e)
		}
	}
	s.downloads, e = transfer.New(filepath.Join(cfg.Dir, "queue.json"), s.files, s.demo, cfg.FetchUID, func(t transfer.Task) {
		s.audit.record(t.User, "local", "下载 · "+t.Status, t.Path, t.Status == "complete")
	})
	if e != nil {
		s.downloads = transfer.Disabled()
		s.warn("下载服务已暂停", "请检查 queue.json。原队列未修改，系统不会重放或覆盖损坏的任务。", "downloads", e)
	}
	static, e := fs.Sub(desktop, "static")
	if e != nil {
		return nil, e
	}
	s.static = http.FileServerFS(static)
	s.loadReleases()
	s.metrics.init(s.demo)
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	if !cfg.Demo && s.downloads.Available() {
		if cfg.FetchUID <= 0 {
			s.warn("下载进程未就绪", "请核对下载服务的独立身份。管理页不会代替它访问下载源。", "downloads", os.ErrPermission)
		} else {
			s.loops.Go(func() { s.watchFetch(ctx, cfg.FetchUID) })
		}
	}
	if cfg.Managed && !cfg.Demo {
		if cfg.SFTP == nil {
			s.warn("SFTP 组件未就绪", "请检查专用服务身份，管理 SSH 不受影响。", "shares", os.ErrPermission)
		} else if err := s.startSFTP(ctx, *cfg.SFTP); err != nil {
			s.warn("SFTP 接口不可用", "请检查独立服务与通信目录。", "shares", err)
		}
	}
	if err := s.schedules.init(s.dir); err != nil {
		s.schedules.file = ""
		s.schedules.runs = make(map[string]scheduleStatus)
		s.warn("定时应用已暂停", "请核对 app-jobs.json，检查完成前不会执行定时任务。", "market", err)
	} else {
		s.schedules.wg.Add(1)
		go s.scheduleLoop(ctx)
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
	s.loops.Go(func() { s.media.Watch(ctx) })
	s.loops.Go(func() { s.monitor(ctx) })
	s.loops.Go(func() { s.inbox.Run(ctx) })
	s.loops.Go(func() { s.watchAlerts(ctx) })
	if cfg.Managed && !cfg.Demo {
		s.loops.Go(func() { s.watchMaintenance(ctx) })
	}
	return s, nil
}

func (s *Server) Broker() *plugin.Broker { return s.plugins }
func (s *Server) Close() {
	s.cancel()
	s.loops.Wait()
	s.schedules.wg.Wait()
	s.media.Close()
	s.downloads.Close()
	s.uploads.Sweep(func(string) bool { return false })
	s.hub.Sweep(func(string) bool { return false })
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
		d.Users[demoUser] = model.Account{Role: "admin", Password: pass, Revision: 1}
		d.Groups = []string{"family", "studio"}
		d.Rules = []model.Rule{{Path: "/ocean", Subject: "group:family", Allow: model.Read | model.Browse}}
		return nil
	}); e != nil {
		return e
	}
	for _, dir := range []string{"local/data/下载", "local/data/安装镜像", "local/data/报告", "ocean/data/影像馆", "ocean/data/文档", "ocean/data/音乐", "ocean/data/项目资料"} {
		if e = os.MkdirAll(filepath.Join(volumes, dir), 0700); e != nil {
			return e
		}
	}
	wall, e := desktop.ReadFile("static/coast.png")
	if e != nil {
		return e
	}
	for name, b := range map[string][]byte{
		"ocean/data/影像馆/作死Nas · 夏日.png": wall,
		"ocean/data/文档/使用说明.txt":        []byte("欢迎来到 作死Nas。\n\n这是本机临时演示。文件操作在独立目录中真实执行。\n演示数据将在程序退出时清理。请勿存入重要资料。\n"),
		"ocean/data/项目资料/归档计划.md":       []byte("# 归档计划\n\n- 核对文件摘要\n- 验证离线备份\n- 做一次恢复演练\n"),
		"ocean/data/文档/归档计划（副本）.md":     []byte("# 归档计划\n\n- 核对文件摘要\n- 验证离线备份\n- 做一次恢复演练\n"),
		"ocean/data/欢迎使用.txt":           []byte("作死Nas\n打开底部程序坞，开始探索你的私有存储。\n"),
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
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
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
	case "GET /api/theme", "PUT /api/theme", "DELETE /api/theme", "POST /api/theme/preview":
		return s.themeAPI(w, r, a)
	case "GET /api/avatar", "PUT /api/avatar", "DELETE /api/avatar":
		return s.avatarAPI(w, r, a)
	case "POST /api/account":
		return s.account(w, r, a)
	case "GET /api/overview":
		volumes, e := s.files.List(a.User, "/")
		if e != nil {
			return nil, e
		}
		result := map[string]any{"volumes": volumes, "host": s.metrics.hostname, "events": s.audit.list(a.User, a.Admin, 8)}
		result["inbox"], result["unread"] = s.inbox.Inbox(a.User, a.Admin, 40)
		if a.Admin {
			result["alerts"] = s.notices(r.Context(), volumes)
		}
		if a.Admin {
			result["history"] = s.metrics.series()
			result["system"] = s.metrics.system
			result["cores"] = s.metrics.cores
		}
		if s.demo && s.store.Snapshot().Users[a.User].CanDownload() {
			result["sampleURL"] = transfer.SampleURL
			result["sampleHash"] = secure.Digest(transfer.Sample)
		}
		return result, nil
	case "GET /api/downloads", "POST /api/downloads":
		if !s.store.Snapshot().Users[a.User].CanDownload() {
			return nil, os.ErrPermission
		}
		if !s.downloads.Available() {
			return nil, errors.New("下载队列不可用，请联系管理员核对系统状态")
		}
		if method == "GET" {
			return s.downloads.List(a.User, a.Admin), nil
		}
		return s.download(w, r, a)
	case "GET /api/store", "POST /api/store":
		return s.storeAPI(w, r, a)
	case "GET /api/app-data", "POST /api/app-data":
		return s.personalAPI(w, r, a)
	case "POST /api/apps":
		return s.runApp(w, r, a)
	case "GET /api/events":
		return s.audit.list(a.User, a.Admin, 500), nil
	case "GET /api/uploads", "POST /api/uploads", "PUT /api/uploads":
		return s.uploadAPI(w, r, a)
	case "GET /api/files", "GET /api/trash", "POST /api/files", "PUT /api/files", "GET /api/search", "GET /api/content", "HEAD /api/content", "GET /api/archive", "GET /api/stat":
		return s.fileAPI(w, r, a)
	}
	if !a.Admin {
		return nil, os.ErrPermission
	}
	switch method + " " + p {
	case "GET /api/entrance", "POST /api/entrance":
		return s.entranceAPI(w, r, a)
	case "GET /api/remote", "POST /api/remote":
		return s.remoteAPI(w, r, a)
	case "GET /api/media", "POST /api/media":
		return s.mediaAPI(w, r, a)
	case "POST /api/power":
		return s.power(w, r, a)
	case "GET /api/release", "POST /api/release":
		return s.releaseAPI(w, r, a)
	case "GET /api/system", "POST /api/system":
		return s.systemAPI(w, r, a)
	case "GET /api/access":
		return s.access(r)
	case "POST /api/policy", "GET /api/policy":
		return s.policy(w, r, a)
	case "POST /api/host", "GET /api/host":
		return s.hostAPI(w, r, a)
	case "POST /api/install":
		return s.installVM(w, r, a)
	case "GET /api/plugins":
		if s.offline.workersDown.Load() || s.plugins == nil {
			return nil, errToolsOffline
		}
		return s.plugins.Status(), nil
	case "GET /api/report":
		if s.offline.workersDown.Load() || s.plugins == nil {
			return nil, errToolsOffline
		}
		return s.plugins.Report(r.URL.Query().Get("id"))
	case "POST /api/plugins":
		if s.offline.workersDown.Load() || s.plugins == nil {
			return nil, errToolsOffline
		}
		return s.configure(w, r, a)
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
		case "inventory", "monitor", "services", "smart", "logs", "vms":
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
	if v.System != nil || v.Market != nil {
		return nil, os.ErrPermission
	}
	switch v.Op {
	case "plan", "delete-plan", "mount", "service", "vm", "smart-settings", "smart-scan", "disk-settings", "disk-test", "pool-maintenance":
		if err := s.alive(a); err != nil {
			return nil, err
		}
	case "commit", "delete":
		if e := s.confirm(a, in.Password); e != nil {
			return nil, e
		}
	default:
		return nil, os.ErrPermission
	}
	v.Owner = a.ID
	target := strings.TrimSpace(v.Name + " " + v.Action)
	if v.Op == "commit" {
		target = "创建存储池 " + secure.Digest(v.Token)[:12]
	}
	var out host.Reply
	var e error
	if v.Op == "delete-plan" || v.Op == "delete" {
		s.marketMu.Lock()
		defer s.marketMu.Unlock()
		if s.downloads.Busy() {
			e = errors.New("请先等待下载完成或暂停任务")
		} else {
			e = s.files.RemoveVolume(v.Name, func() error {
				if err := s.alive(a); err != nil {
					return err
				}
				var err error
				out, err = s.host.Do(r.Context(), v)
				return err
			})
		}
	} else {
		out, e = s.host.Do(r.Context(), v)
	}
	if v.Op == "delete" || v.Op == "mount" || v.Op == "commit" || v.Op == "smart-settings" || v.Op == "smart-scan" || v.Op == "pool-maintenance" {
		s.health.invalidate()
	}
	if out.Plan != nil {
		target = out.Plan.Name + " " + strings.Join(v.Disks, ",") + " " + secure.Digest(out.Plan.Token)[:12]
	}
	s.audit.record(a.User, ip(r), "主机 · "+v.Op, target, e == nil)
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
	s.audit.record(a.User, ip(r), "安装虚拟机", in.VM.Name, e == nil)
	return success, e
}
func (s *Server) configure(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	var in struct {
		ID     string      `json:"id"`
		Scan   string      `json:"scan"`
		Action string      `json:"action"`
		Grant  model.Grant `json:"grant"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if in.Action != "run" {
		if e := s.alive(a); e != nil {
			return nil, e
		}
	}
	var e error
	if in.Action == "accept" && in.ID == "verify" {
		e = s.plugins.Accept(in.Scan)
	} else {
		e = s.plugins.Configure(r.Context(), in.ID, in.Action, in.Grant)
	}
	s.audit.record(a.User, ip(r), "插件 · "+in.Action, in.ID, e == nil)
	return success, e
}
func (s *Server) download(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	var in struct {
		ID      string `json:"id"`
		Action  string `json:"action"`
		URL     string `json:"url"`
		Path    string `json:"path"`
		Hash    string `json:"sha256"`
		Threads int    `json:"threads"`
		Direct  bool   `json:"direct"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if in.Action == "cancel" {
		return success, s.downloads.Cancel(a.User, in.ID, a.Admin)
	}
	if in.Action != "add" || in.Direct && !a.Admin {
		return nil, os.ErrPermission
	}
	s.networkMu.Lock()
	defer s.networkMu.Unlock()
	proxy := ""
	var profile netcfg.Profile
	if s.managed {
		info, err := s.osCall(r.Context(), "proxy", a.User)
		if err != nil {
			return nil, err
		}
		if info.TrialID != "" {
			return nil, errors.New("请先确认当前网络设置")
		}
		profile = info.Settings.NetworkProfile()
		if in.Direct && profile.Required {
			return nil, netcfg.ErrPolicy
		}
		if !in.Direct {
			proxy = info.Settings.Download()
		}
	}
	if in.Threads == 0 {
		in.Threads = 4
	}
	id, e := s.downloads.AddManaged(a.User, in.URL, in.Path, in.Hash, in.Threads, proxy, profile, func() bool {
		current := s.store.Snapshot().Users[a.User]
		return current.CanDownload() && current.Revision == a.Revision
	})
	s.audit.record(a.User, ip(r), "提交下载", in.Path, e == nil)
	return map[string]string{"id": id}, e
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
