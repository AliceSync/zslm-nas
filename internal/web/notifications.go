package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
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
		sender = notify.Sender{Network: s.networkProfile, Name: func() string { return s.store.Snapshot().DeviceName() }}
	}
	var err error
	s.inbox, err = notify.OpenForWeb(s.dir, func() map[string]bool {
		users := map[string]bool{}
		for name, u := range s.store.Snapshot().Users {
			if !u.Disabled {
				users[name] = u.Role == "admin"
			}
		}
		return users
	}, sender)
	s.audit.event = s.event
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

func storageToolName(id string) string {
	switch id {
	case "verify":
		return "完整性校验"
	case "dedup":
		return "重复文件检查"
	case "index":
		return "文件索引"
	}
	return ""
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
			ev.User, ev.App, ev.Tab = "", "shares", "webdav"
			ev.Title, ev.Detail = "WebDAV 文件变更", "设备已通过 WebDAV 写入或整理文件。"
		}
	case "设置 DLNA", "停用 DLNA":
		ev.User, ev.Category, ev.App, ev.Tab, ev.Title = "", "service", "shares", "dlna", name
	case "共享协议":
		protocol, _, _ := strings.Cut(v.Target, " ")
		label := map[string]string{"ftp": "FTPS", "smb": "SMB", "nfs": "NFS", "webdav": "WebDAV"}[protocol]
		change := map[string]string{"add": "添加目录授权", "rotate": "重置共享密码", "update": "修改授权", "disable": "停用共享", "enable": "启用共享", "delete": "撤销共享", "retry": "重新启动"}[op]
		if label == "" || change == "" {
			return
		}
		ev.User, ev.Category, ev.App, ev.Tab, ev.Title = "", "service", "shares", protocol, label+" · "+change
	case "SFTP 授权":
		ev.Category, ev.App, ev.Tab, ev.Title = "service", "shares", "sftp", "SFTP 授权变更"
	case "存储工具扫描":
		label := storageToolName(op)
		if label == "" || !model.Name(v.User) {
			return
		}
		ev.App, ev.Tab, ev.Category, ev.Title = "plugins", op, "app", label+"已完成"
		if !v.OK {
			ev.Title = label + "失败"
		}
		ev.Detail = "请在存储工具中查看个人报告。"
	case "AutoTask":
		if op != "安装" && op != "启动" && op != "停止" && op != "卸载" {
			return
		}
		ev.User, ev.Category, ev.App, ev.Tab = "", "service", "system", "addons"
		ev.Title = "AutoTask · " + op
		ev.Detail = "可在系统设置的附加组件中查看状态和日志。"
	case "应用商店", "应用权限", "定时应用":
		ev.Category, ev.App, ev.Title = "app", "market", name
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
		case "check", "upgrade", "driver", "package-plan", "package-apply", "stop-maintenance":
			ev.Category, ev.Title = "update", "系统维护任务"
			ev.Detail = "任务已提交。可在系统设置中查看进度和结果。"
			if v.OK && v.JobID != "" {
				ev.JobID = v.JobID
				ev.App = "events"
				ev.Detail = "任务已提交。点击查看对应的维护记录。"
			}
			if op == "stop-maintenance" {
				ev.Detail = "已请求停止任务。可在日志中心查看结果。"
			}
		case "settings":
			ev.Category, ev.Title, ev.Tab = "update", "维护设置变更", "schedule"
		case "作死Nas 版本检查":
			ev.Category, ev.Title, ev.Tab = "update", op, "release"
			ev.Detail = "查看当前版本、最新版本和上次成功检查时间。"
		case "activate", "public-key":
			ev.Category, ev.Title, ev.Tab = "security", "管理员 SSH 设置变更", "ssh"
		case "poweroff":
			ev.Title = "系统即将关机"
		case "reboot":
			ev.Title = "系统即将重启"
		}
	case "安装虚拟机", "主机":
		ev.User = ""
		ev.Category, ev.App, ev.Title = "service", "services", "服务或虚拟机变更"
		if op == "plan" || op == "delete-plan" || op == "reclaim-plan" || op == "force-unmount-plan" || op == "destroy-plan" || op == "discover" {
			return
		}
		if op == "ups" {
			ev.Category, ev.App, ev.Tab, ev.Title = "system", "system", "ups", "UPS 设置变更"
		} else if op == "interfaces" {
			ev.Category, ev.App, ev.Tab, ev.Title = "network", "system", "interfaces", "网卡配置变更"
		} else if op == "firewall" {
			ev.Category, ev.App, ev.Tab, ev.Title = "security", "system", "firewall", "防火墙策略变更"
		} else if op == "vm-network" {
			ev.Category, ev.App, ev.Title = "network", "vm", "虚拟网络变更"
		} else if name == "安装虚拟机" || op == "vm" {
			ev.App, ev.Title = "vm", "虚拟机变更"
		}
		if title := (map[string]string{"fs-check": "提交文件系统离线检查", "fs-repair": "提交文件系统离线修复", "replace": "更换存储池成员", "recovery-open": "开启存储池恢复检查", "recovery-check": "重建后一致性检查", "app-storage": "更改应用数据默认位置", "pool-label": "编辑存储池名称", "commit": "创建存储池", "mount": "核验并挂载存储池", "delete": "删除空存储池", "destroy": "销毁存储池及文件", "adopt": "接管已有存储池", "reclaim": "复用已卸载的成员盘", "force-unmount": "中止传输并卸载存储池", "unmount": "卸载存储池", "smart-scan": "扫描磁盘健康", "smart-settings": "调整磁盘健康计划", "disk-settings": "调整磁盘休眠", "disk-test": "磁盘自检", "pool-maintenance": "存储池一致性检查与修复"})[op]; title != "" {
			ev.Category, ev.App, ev.Title = "storage", "storage", title
			if op == "commit" || op == "smart-scan" {
				ev.Detail = "请求已受理。请在存储管理中查看最新状态。"
			}
		}
	case "远程访问", "网页端口":
		ev.User = ""
		ev.Category, ev.App, ev.Title = "network", "system", name+"变更"
		if name == "远程访问" {
			ev.Tab = "remote"
		} else {
			ev.Tab = "access"
		}
	default:
		return
	}
	if ev.Detail == "" {
		ev.Detail = "已完成。详情见日志中心。"
	}
	if !v.OK {
		ev.App, ev.Tab = "events", "user"
		if ev.User == "" {
			ev.Tab = "system"
		}
		switch {
		case strings.HasPrefix(name, "WebDAV "):
			ev.Title = "WebDAV 文件操作失败"
		case name == "上传文件" || name == "完成分块上传":
			ev.Title = "上传失败"
		case name == "系统" && op == "reboot":
			ev.Title = "重启请求未执行"
		case name == "系统" && op == "poweroff":
			ev.Title = "关机请求未执行"
		}
		ev.Detail = "操作未完成，请查看日志中心。"
	}
	s.inbox.Publish(ev)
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
			for _, a := range s.notices(ctx, volumes, "") {
				if a.updateKey != "" {
					continue
				}
				cat := map[string]string{"storage": "storage", "files": "storage", "system": "update", "events": "update", "settings": "security", "plugins": "app", "market": "app", "shares": "service"}[a.App]
				if cat == "" || a.Tab == "ups" {
					cat = "system"
				}
				rows = append(rows, notify.Event{JobID: a.JobID, Tab: a.Tab, Category: cat, App: a.App, Level: a.Level, Title: a.Title, Detail: a.Detail})
			}
			for _, ev := range s.inbox.Alerts(rows) {
				s.audit.system(ev.App, ev.Title, ev.Detail, ev.JobID, ev.Level == "blue")
			}
			break
		}
	}
}
