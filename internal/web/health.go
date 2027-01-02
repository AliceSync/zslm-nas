package web

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/plugin"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

// Health notices are for interactive use only. Never use a cached observation
// to authorize a mount, a write, or any other host operation.
type healthCache struct {
	mu      sync.Mutex
	at      time.Time
	status  host.Reply
	offline bool
}

func (c *healthCache) invalidate() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}
func (c *healthCache) snapshot(ctx context.Context, api host.API) (host.Reply, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) < 9*time.Second {
		return c.status, c.offline
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	snapshot, err := api.Do(ctx, host.Request{Op: "health"})
	if err != nil && ctx.Err() == context.Canceled {
		return host.Reply{}, true
	}
	c.status, c.offline, c.at = snapshot, err != nil, time.Now()
	return snapshot, err != nil
}

type alert struct {
	updateKey string
	Tab       string `json:"tab,omitempty"`
	JobID     string `json:"jobId,omitempty"`
	Level     string `json:"level"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	App       string `json:"app"`
}

func (s *Server) notices(ctx context.Context, visible []vault.Entry, user string) []alert {
	h, offline := s.health.snapshot(ctx, s.host)
	var until time.Time
	var warning string
	if s.webTLS != nil {
		tls := s.webTLS.Status()
		until = tls.Until
		warning = tls.Warning
	}
	rows := assess(h, offline, visible, s.pluginStatus(user), time.Now(), until, s.demo)
	rows = append(rows, s.componentAlerts()...)
	if warning != "" {
		rows = append(rows, alert{Level: "orange", Title: "HTTPS 证书需要确认", Detail: warning, App: "system", Tab: "access"})
	}
	if s.ports != nil {
		if warn := s.ports.Status().Warning; warn != "" {
			rows = append(rows, alert{Level: "orange", Title: "管理入口已调整", Detail: warn, App: "system", Tab: "access"})
		}
	}
	if s.managed {
		rows = s.maintenance.appendTo(rows)
		rows = s.shareAlerts.appendTo(rows)
		if u := h.UPS; u != nil {
			var title, detail string
			level := "orange"
			switch {
			case u.Warning != "":
				title = "UPS 需要检查"
				detail = u.Warning
			case u.Pending != "":
				level = "red"
				title = "UPS 已触发关机"
				detail = u.Pending
			case u.Reading != nil && u.Reading.Battery:
				title = "市电中断，UPS 使用电池供电"
				if u.Reading.Low {
					level = "red"
					title = "UPS 电量不足"
				}
				if u.Policy.Shutdown && !u.Reading.Inhibit {
					detail = "自动关机策略已启用。"
				} else {
					detail = "请检查供电并及时保存工作。"
				}
			case u.Reading != nil && u.Reading.Replace:
				title = "UPS 提示更换电池"
				detail = "请检查电池状态。"
			}
			if title != "" {
				rows = append(rows, alert{Level: level, Title: title, Detail: detail, App: "system", Tab: "ups"})
			}
		}
	}
	rows = s.releaseAlerts(rows)
	if share := s.store.Snapshot().Media; share != nil && !s.demo {
		if m := s.media.Status(); m.Share != nil && (!m.Running || !m.Discovery || m.Warning != "") {
			rows = append(rows, alert{Level: "orange", Title: "DLNA 服务异常", Detail: "请在系统设置的共享协议中检查监听地址、发现服务和授权目录。", App: "shares", Tab: "dlna"})
		}
	}
	if s.extra != nil {
		rows = append(rows, s.extra.alerts()...)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Level == "red" && rows[j].Level != "red" })
	return rows
}
func assess(h host.Reply, offline bool, visible []vault.Entry, plugins []plugin.Status, now, expiry time.Time, demo bool) []alert {
	out := []alert{}
	add := func(level, title, detail, app string) {
		out = append(out, alert{Level: level, Title: title, Detail: detail, App: app})
	}
	online := map[string]bool{}
	for _, v := range visible {
		online[v.Name] = true
		if demo || v.Total <= 0 {
			continue
		}
		if v.Free <= vault.MinReserve {
			add("red", "卷 "+v.Name+" 空间不足", "可用空间已到达写入保留线。请先备份、清理或迁移文件。", "files")
		} else if v.Free <= v.Total/10 {
			add("orange", "卷 "+v.Name+" 剩余空间较少", "可用容量不超过 10%。请提前规划空间。", "files")
		}
	}
	if len(visible) == 0 && !offline && len(h.Volumes) == 0 {
		add("blue", "尚未创建存储池", "在存储管理中创建或导入存储池后即可使用个人文件。", "storage")
	}
	if offline {
		add("red", "无法读取存储状态", "请确认主机代理正在运行并检查服务日志。", "storage")
	} else {
		if r := h.Health; r != nil {
			if r.Problem != "" {
				add("orange", "磁盘健康采样异常", r.Problem, "storage")
			}
			for _, d := range r.Readings {
				switch {
				case d.State == "failed" || d.Unresolved:
					add("red", "磁盘 "+d.Name+" 报告故障", d.Detail+"。请核对序列号、检查备份并安排更换。", "storage")
				case d.State == "warning":
					add("orange", "磁盘 "+d.Name+" 健康告警", d.Detail, "storage")
				}
			}
		}
		for _, v := range h.Volumes {
			var a *host.Array
			matches := 0
			for i := range h.Arrays {
				if v.UUID != "" && h.Arrays[i].UUID == v.UUID {
					a = &h.Arrays[i]
					matches++
				}
			}
			title := "卷 " + v.Name
			if v.DisplayName != "" && v.DisplayName != v.Name {
				title = "卷 " + v.DisplayName + "（" + v.Name + "）"
			}
			switch j := h.FSChecks[v.Name]; j.Status {
			case "damaged":
				out = append(out, alert{Level: "red", Title: title + " 文件系统异常", Detail: "请保持离线，核对备份和硬件，在检查与修复中查看报告。", App: "storage", Tab: "maintenance"})
			case "error", "interrupted", "unknown":
				out = append(out, alert{Level: "orange", Title: title + " 离线维护未完成", Detail: "请检查工具输出与系统日志，先重新进行只读检查。", App: "storage", Tab: "maintenance"})
			}
			md := v.Level != "single" && !strings.HasPrefix(v.Level, "zfs")
			switch {
			case v.Protection != "":
				add("red", title+" 已进入保护", v.Protection+"。文件服务已暂停，请核对硬件和备份后手动恢复。", "storage")
			case v.Stage == "offline":
				continue
			case v.Stage == "retiring" || v.Stage == "retired":
				add("red", title+" 正在移除", "若长时间未完成，请核对主机代理日志和残留签名。", "storage")
			case !md && v.PoolState != "" && v.PoolState != "ONLINE":
				add("red", title+" ZFS 状态异常", v.PoolState+"。请检查存储池和备份。", "storage")
			case v.Stage != "ready" && v.Stage != "formatted" && v.Stage != "syncing":
				add("red", title+" 初始化未完成", "请核对任务进度与代理日志。操作中断后请依照恢复文档检查，避免重复创建。", "storage")
			case md && matches > 1:
				add("red", title+" 身份冲突", "多个阵列使用相同的 UUID。请离线核对所有成员和备份。", "storage")
			case md && a == nil:
				add("red", title+" 未组装", "内核未报告对应的 MD 阵列。请核对成员磁盘与 UUID，不要重新创建阵列。", "storage")
			case md && v.Stage == "syncing" && a.Level == "raid"+v.Level && len(a.Disks) == len(v.Disks) && a.OnlineState() &&
				(a.Degraded == 0 || v.Level == "5" && a.Degraded == 1) && (a.Sync == "recover" || a.Sync == "resync"):
				add("blue", title+" 正在初次同步", "同步完成并核验所有成员前，文件服务保持关闭。可在存储管理中查看进度。", "storage")
			case md && a.Degraded > 0:
				msg := fmt.Sprintf("RAID %s 有 %d 个成员未正常工作。", v.Level, a.Degraded)
				if v.Mounted {
					msg += "请减少写入并核实独立备份。"
				} else {
					msg += "暂不挂载，请核实成员与独立备份。"
				}
				add("red", title+" 已降级", msg, "storage")
			case md && (a.Degraded < 0 || a.Level != "raid"+v.Level || len(a.Disks) != len(v.Disks) || !a.OnlineState()):
				add("red", title+" 状态异常", "阵列状态、级别或成员数量与记录不符。请核对后再操作。", "storage")
			case v.IdentityIssue != "":
				add("red", title+" 身份不匹配", v.IdentityIssue, "storage")
			case !v.Mounted || !online[v.Name]:
				add("orange", title+" 尚未就绪", "文件服务尚未开放。请核对文件系统身份、权限与挂载状态。", "storage")
			}
		}
	}
	for _, p := range plugins {
		if p.Status == "error" {
			add("orange", storageToolName(p.ID)+"运行失败", "请检查个人目录和扫描详情。", "plugins")
			out[len(out)-1].Tab = p.ID
		} else if p.ID == "verify" && p.Status != "disabled" && p.Last != nil && p.Last.Alerts > 0 && !p.Last.Accepted {
			add("orange", "完整性校验发现变化", fmt.Sprintf("最近一次检查发现 %d 项变化，请对照预期修改与备份。", p.Last.Alerts), "plugins")
			out[len(out)-1].Tab = "verify"
		}
	}
	if !expiry.IsZero() && expiry.Sub(now) <= 30*24*time.Hour {
		level := "orange"
		if !expiry.After(now) {
			level = "red"
		}
		add(level, "检查 HTTPS 证书", "证书有效期至 "+expiry.UTC().Format("2006-01-02 15:04 UTC")+"。请在系统设置核对证书状态和指纹。", "system")
		out[len(out)-1].Tab = "access"
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Level == "red" && out[j].Level != "red" })
	return out
}

func (s *Server) releaseAlerts(rows []alert) []alert {
	if update := s.releases.view(); update.Available {
		detail := "请在系统设置中查看发行说明。暂未找到包含安装包和校验清单的新版本。"
		if update.InstallerURL != "" {
			detail = "可查看 v" + update.Installer + " 的安装包。请在系统设置中查看发行说明，独立核验后再升级。"
		}
		key, name := "release/"+update.Latest, "作死Nas "+update.Latest
		if update.LatestBuild != "" {
			key += "/" + update.LatestBuild
			name += " · 构建 " + update.LatestBuild
		}
		rows = append(rows, alert{Level: "blue", updateKey: key, Title: name + " 已发布", Detail: detail, App: "system", Tab: "release"})
	} else if update.Problem != "" {
		rows = append(rows, alert{Level: "orange", Title: "作死Nas 版本检查未完成", Detail: update.Problem, App: "system", Tab: "release"})
	}
	return rows
}
