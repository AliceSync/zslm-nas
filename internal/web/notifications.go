package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/notify"
)

func (s *Server) networkProfile(ctx context.Context) (netcfg.Profile, error) {
	if s.demo {
		return netcfg.Profile{}, errors.New("本机演示不发送外部请求")
	}
	if !s.managed {
		return netcfg.Profile{}, nil
	}
	st, err := s.osCall(ctx, "proxy", "system")
	if err != nil {
		return netcfg.Profile{}, err
	}
	return st.Settings.NetworkProfile(), nil
}
func (s *Server) initInbox(sender notify.Transport) error {
	if sender == nil {
		sender = notify.Sender{Network: s.networkProfile}
	}
	var err error
	s.inbox, err = notify.Open(s.dir, func() map[string]bool {
		users := map[string]bool{}
		for name, u := range s.store.Snapshot().Users {
			if !u.Disabled {
				users[name] = u.Role == "admin"
			}
		}
		return users
	}, sender)
	if err == nil {
		s.audit.event = s.event
	}
	return err
}

func (s *Server) notifications(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if r.Method == "GET" {
		p := s.inbox.Profile(a.User)
		return map[string]any{"profile": p.Public(), "delivery": s.inbox.Deliveries(a.User), "restricted": p.Restricted(a.Admin)}, nil
	}
	var in struct {
		Action    string         `json:"action"`
		Purpose   string         `json:"purpose"`
		ID        string         `json:"id"`
		Challenge string         `json:"challenge"`
		Code      string         `json:"code"`
		Mail      notify.Mail    `json:"mail"`
		Channel   notify.Channel `json:"channel"`
	}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	if err := s.alive(a); err != nil {
		return nil, err
	}
	if in.Action == "read" {
		return success, s.inbox.Read(a.User, a.Admin, in.ID)
	}
	if s.demo {
		return nil, errors.New("演示模式不保存推送凭据或发送外部消息")
	}
	var err error
	switch in.Action {
	case "code":
		return s.sendSettingsCode(r.Context(), a, in.Purpose, in.Mail)
	case "verify":
		err = s.verifyMail(a, in.Challenge, in.Code)
	case "remove-mail":
		s.systemMu.Lock()
		defer s.systemMu.Unlock()
		if err = s.alive(a); err != nil {
			return nil, err
		}
		if s.store.Snapshot().Users[a.User].EmailOTP {
			return nil, errors.New("请先停用邮箱二步验证")
		}
		err = s.inbox.Update(a.User, func(p *notify.Profile) error {
			p.Mail = notify.Mail{}
			p.Channels = slices.DeleteFunc(p.Channels, func(c notify.Channel) bool { return c.Kind == "mail" })
			return nil
		})
	case "save":
		err = s.inbox.Update(a.User, func(p *notify.Profile) error { return p.Set(in.Channel, a.Admin) })
	case "delete":
		err = s.inbox.Update(a.User, func(p *notify.Profile) error {
			if _, ok := p.Channel(in.ID); !ok {
				return os.ErrNotExist
			}
			p.Channels = slices.DeleteFunc(p.Channels, func(c notify.Channel) bool { return c.ID == in.ID })
			return nil
		})
	case "test":
		if !s.auth.allow("test:"+a.User, 10) {
			return nil, errSlow
		}
		err = s.inbox.Test(r.Context(), a.User, in.ID)
	default:
		return nil, os.ErrPermission
	}
	s.audit.record(a.User, ip(r), "通知设置 · "+in.Action, "", err == nil)
	return success, err
}

// Only stable, system-authored text is forwarded. Do not propagate user file
// names, URLs, commands, app-provided content, or secrets to push services.
func (s *Server) event(v Event) {
	ev := notify.Event{User: v.User, Level: "blue"}
	if !v.OK {
		ev.Level = "orange"
	}
	name, op, _ := strings.Cut(v.Action, " · ")
	switch name {
	case "登录", "中继登录", "初始化":
		ev.Category, ev.App = "security", "settings"
		ev.Title = "账户" + name
		if !v.OK {
			ev.Title += "失败"
			ev.User = ""
		} else {
			ev.Title += "成功"
			ev.Detail = "若非本人操作，请修改密码并检查账户安全。"
		}
	case "账户安全", "权限", "开通管理员登录":
		ev.Category, ev.App, ev.Title = "security", "settings", "账户或权限变更"
		if name == "权限" {
			ev.User, ev.App = "", "policy"
		}
	case "通知设置":
		if op != "save" && op != "delete" && op != "remove-mail" && op != "verify" {
			return
		}
		ev.Category, ev.App, ev.Title = "security", "settings", "邮箱或推送设置变更"
	case "下载":
		ev.Category, ev.App = "download", "downloads"
		ev.Title = map[string]string{"complete": "下载完成", "cancelled": "下载已取消", "failed": "下载失败"}[op]
		if ev.Title == "" {
			return
		}
		ev.Detail = map[string]string{"complete": "文件已保存，可在下载中心打开所在文件夹。", "cancelled": "任务已停止，未发布未完成的文件。"}[op]
	case "文件", "上传文件", "更新文件", "完成分块上传", "WebDAV PUT", "WebDAV MKCOL", "WebDAV MOVE", "WebDAV COPY", "WebDAV DELETE":
		ev.Category, ev.App, ev.Title = "file", "files", name
		switch name {
		case "文件":
			info, ok := map[string][2]string{
				"mkdir":   {"新建文件夹", "新目录已创建，可以添加文件或配置权限。"},
				"copy":    {"复制文件", "副本已保存到目标目录。"},
				"move":    {"移动或重命名", "文件或文件夹已保存到新的位置。"},
				"trash":   {"移入回收站", "在清空回收站前仍可还原。"},
				"restore": {"从回收站还原", "内容已回到原来的文件夹。"},
				"purge":   {"永久删除", "已从回收站移除，无法在系统中还原。"},
			}[op]
			if !ok {
				return
			}
			ev.Title, ev.Detail = info[0], info[1]
			if op == "trash" || op == "purge" {
				ev.App = "trash"
			}
		case "上传文件", "完成分块上传":
			ev.Title, ev.Detail = "上传完成", "文件已保存，可在文件管理中查看。"
		case "更新文件":
			ev.Detail = "文件的新版本已保存。"
		default:
			ev.Title, ev.Detail = "WebDAV 文件变更", "设备已通过 WebDAV 写入或整理文件。"
		}
	case "设置 DLNA", "停用 DLNA":
		ev.User, ev.Category, ev.App, ev.Title = "", "service", "shares", name
	case "应用商店", "插件扫描", "插件", "定时应用":
		ev.Category, ev.App, ev.Title = "app", "market", name
		if name == "插件" || name == "插件扫描" {
			ev.App = "plugins"
		}
		if name != "定时应用" {
			ev.User = ""
		} else {
			ev.Title += " · " + op
		}
	case "系统":
		ev.User = ""
		ev.Category, ev.App, ev.Title = "system", "system", "系统设置变更"
		switch op {
		case "network", "network-keep", "network-restore":
			ev.Category, ev.Title = "network", "网络设置变更"
		case "check", "upgrade", "driver", "package-plan", "package-apply":
			ev.Category, ev.Title = "update", "系统维护任务"
			ev.Detail = "任务已提交。可在系统管理中查看进度和结果。"
		case "settings":
			ev.Category, ev.Title = "update", "维护设置变更"
		case "作死Nas 版本检查":
			ev.Category, ev.Title = "update", op
			ev.Detail = "查看当前版本、最新版本和上次成功检查时间。"
		case "activate", "public-key":
			ev.Category, ev.Title = "security", "管理员 SSH 设置变更"
		case "poweroff":
			ev.Title = "系统即将关机"
		case "reboot":
			ev.Title = "系统即将重启"
		}
	case "安装虚拟机", "主机":
		ev.User = ""
		ev.Category, ev.App, ev.Title = "service", "services", "服务或虚拟机变更"
		if op == "plan" || op == "delete-plan" {
			return
		}
		if name == "安装虚拟机" || op == "vm" {
			ev.App, ev.Title = "vm", "虚拟机变更"
		}
		if title := (map[string]string{"commit": "创建存储池", "mount": "核验并挂载存储池", "delete": "删除空存储池", "smart-scan": "扫描磁盘健康", "smart-settings": "调整磁盘健康计划"})[op]; title != "" {
			ev.Category, ev.App, ev.Title = "storage", "storage", title
			if op == "commit" || op == "smart-scan" {
				ev.Detail = "请求已受理。请在存储管理中查看最新状态。"
			}
		}
	case "远程访问", "网页端口":
		ev.User = ""
		ev.Category, ev.App, ev.Title = "network", "settings", name+"变更"
		if name == "远程访问" {
			ev.App = "remote"
		}
	default:
		return
	}
	if ev.Detail == "" {
		ev.Detail = "已完成。详情见活动日志。"
	}
	if !v.OK {
		if name == "上传文件" || name == "完成分块上传" {
			ev.Title = "上传失败"
		}
		ev.Detail = "操作未完成，请查看活动日志。"
	}
	s.inbox.Publish(ev)
}

func (s *Server) appNotification(user, id string) {
	if s.inbox == nil || !s.auth.allow("app-notify:"+user+":"+id, 10) {
		return
	}
	s.inbox.Publish(notify.Event{User: user, Category: "app", App: "market", Level: "blue", Title: "应用任务已完成", Detail: "应用 " + id + " 已报告完成，请在应用中查看结果。"})
}

func (s *Server) watchAlerts(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for name, u := range s.store.Snapshot().Users {
			if u.Disabled || u.Role != "admin" {
				continue
			}
			volumes, e := s.files.List(name, "/")
			if e != nil {
				break
			}
			var rows []notify.Event
			for _, a := range s.notices(ctx, volumes) {
				cat := map[string]string{"storage": "storage", "files": "storage", "system": "update", "settings": "security", "plugins": "app", "market": "app", "shares": "service"}[a.App]
				if cat == "" {
					cat = "system"
				}
				rows = append(rows, notify.Event{Category: cat, App: a.App, Level: a.Level, Title: a.Title, Detail: a.Detail})
			}
			s.inbox.Alerts(rows)
			break
		}
	}
}
