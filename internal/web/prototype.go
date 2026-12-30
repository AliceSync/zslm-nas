//go:build nasprototype

package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/market"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/notify"
	"github.com/AliceSync/zslm-nas/internal/transfer"
)

// Only a package-local test can pass this initializer to New. Importing
// the test catalog never grants access to the privileged machine agent.
type labComponent struct {
	*Server
	catalog   *market.Manager
	downloads *transfer.Queue
	schedules appSchedules
}

func (s *labComponent) appNotification(user, id string) {
	if s.inbox == nil || !s.auth.allow("app-notify:"+user+":"+id, 10) {
		return
	}
	s.inbox.Publish(notify.Event{User: user, Category: "app", App: "market", Level: "blue", Title: "应用任务已完成", Detail: "应用 " + id + " 已报告完成，请在应用中查看结果。"})
}

func startLab(ctx context.Context, core *Server) component {
	demo, ok := core.host.(*host.Demo)
	if !ok {
		panic("test components require a disposable Demo host")
	}
	s := &labComponent{Server: core, catalog: demo.LabCatalog()}
	var err error
	s.downloads, err = transfer.New(filepath.Join(s.dir, "queue.json"), s.files, s.demo, 0, func(t transfer.Task) {
		s.audit.record(t.User, "local", "下载 · "+t.Status, t.Path, t.Status == "complete")
	})
	if err != nil {
		s.downloads = transfer.Disabled()
		s.warn("下载服务已暂停", "请检查 queue.json。原队列未修改。", "downloads", err)
	}
	if err := s.schedules.init(s.dir); err != nil {
		s.schedules.file = ""
		s.schedules.runs = make(map[string]scheduleStatus)
		s.warn("定时应用已暂停", "请核对 app-jobs.json。", "market", err)
	} else {
		s.schedules.wg.Add(1)
		go s.scheduleLoop(ctx)
	}
	return s
}
func (s *labComponent) close() {
	s.schedules.wg.Wait()
	s.downloads.Close()
}
func (s *labComponent) busy() bool {
	for _, t := range s.downloads.List("", true) {
		if t.Status == "waiting" || t.Status == "running" {
			return true
		}
	}
	return s.downloads.Busy()
}
func (s *labComponent) checkVolume(name string) error {
	if s.busy() {
		return errors.New("请先等待下载完成或暂停任务")
	}
	if used, err := s.catalog.UsesVolume(name); err != nil || used {
		return errors.New("请先迁出此卷上的应用数据")
	}
	return nil
}
func (s *labComponent) revoke(user string) { s.downloads.Revoke(user) }
func (s *labComponent) alerts() []alert {
	var rows []alert
	for id, g := range s.store.Snapshot().Apps {
		if g.Every > 0 && s.schedules.status(id, g).Result == "error" {
			rows = append(rows, alert{Level: "orange", Title: "应用 " + id + " 的计划未完成", Detail: "请检查运行成员、权限和最近一次结果。", App: "market"})
		}
	}
	return rows
}
func (*labComponent) handles(path string) bool {
	switch path {
	case "/api/apps", "/api/downloads", "/api/store", "/api/app-data":
		return true
	}
	return false
}
func (s *labComponent) request(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	method := r.Method
	switch method + " " + r.URL.Path {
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
	}
	return nil, os.ErrNotExist
}

func (s *labComponent) download(w http.ResponseWriter, r *http.Request, a session) (any, error) {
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
			proxy = profile.Proxy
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
