package web

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/AliceSync/go-nas/internal/host"
	"github.com/AliceSync/go-nas/internal/plugin"
	"github.com/AliceSync/go-nas/internal/vault"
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
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	App    string `json:"app"`
}

func (s *Server) notices(ctx context.Context, visible []vault.Entry) []alert {
	h, offline := s.health.snapshot(ctx, s.host)
	rows := assess(h, offline, visible, s.plugins.Status(), time.Now(), s.tlsUntil, s.demo)
	if s.managed {
		rows = s.maintenance.appendTo(rows)
	}
	if share := s.store.Snapshot().Media; share != nil && !s.demo {
		if m := s.media.Status(); m.Share != nil && (!m.Running || !m.Discovery || m.Warning != "") {
			rows = append(rows, alert{"orange", "DLNA 服务异常", "请在文件共享中检查监听地址、发现服务和授权目录。", "shares"})
		}
	}
	for id, g := range s.store.Snapshot().Apps {
		if g.Every > 0 && s.schedules.status(id, g).Result == "error" {
			rows = append(rows, alert{"orange", "应用计划未完成", "请在商店中检查 " + id + " 的运行成员、权限和最近一次结果。", "market"})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Level == "red" && rows[j].Level != "red" })
	return rows
}
func assess(h host.Reply, offline bool, visible []vault.Entry, plugins []plugin.Status, now, expiry time.Time, demo bool) []alert {
	out := []alert{}
	add := func(level, title, detail, app string) { out = append(out, alert{level, title, detail, app}) }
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
	if !online["local"] {
		add("red", "本地存储不可用", "请检查本地数据目录权限、主机代理与卷身份。", "storage")
	}
	if offline {
		add("red", "无法读取阵列状态", "请确认主机代理正在运行并检查服务日志。", "storage")
	} else {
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
			switch {
			case v.Stage != "ready" && v.Stage != "formatted":
				add("red", title+" 初始化未完成", "请核对任务进度与代理日志。操作中断后请依照恢复文档检查，避免重复创建。", "storage")
			case matches > 1:
				add("red", title+" 身份冲突", "多个阵列使用相同的 UUID。请离线核对所有成员和备份。", "storage")
			case a == nil:
				add("red", title+" 未组装", "内核未报告对应的 MD 阵列。请核对成员磁盘与 UUID，不要重新创建阵列。", "storage")
			case a.Degraded > 0:
				msg := fmt.Sprintf("RAID %s 有 %d 个成员未正常工作。", v.Level, a.Degraded)
				if v.Mounted {
					msg += "请减少写入并核实独立备份。"
				} else {
					msg += "暂不挂载，请核实成员与独立备份。"
				}
				add("red", title+" 已降级", msg, "storage")
			case a.Degraded < 0 || a.Level != "raid"+v.Level || len(a.Disks) != len(v.Disks) || !a.WritableState():
				add("red", title+" 状态异常", "阵列状态、级别或成员数量与记录不符。请核对后再操作。", "storage")
			case v.IdentityIssue != "":
				add("red", title+" 身份不匹配", v.IdentityIssue, "storage")
			case !v.Mounted || !online[v.Name]:
				add("orange", title+" 尚未就绪", "阵列已找到，文件服务尚未开放。请核对文件系统身份、权限与挂载状态。", "storage")
			}
		}
	}
	for _, p := range plugins {
		if p.Status == "error" {
			add("orange", "插件 "+p.ID+" 运行失败", "请核对授权范围、源目录与报告目录的可用性。", "plugins")
		} else if p.ID == "verify" && p.Status != "disabled" && p.Last != nil && p.Last.Alerts > 0 && !p.Last.Accepted {
			add("orange", "完整性检查发现变化", fmt.Sprintf("最近一次检查发现 %d 项变化，请对照预期修改与备份。", p.Last.Alerts), "plugins")
		}
	}
	if !expiry.IsZero() && expiry.Sub(now) <= 30*24*time.Hour {
		level := "orange"
		if !expiry.After(now) {
			level = "red"
		}
		add(level, "检查 HTTPS 证书", "证书有效期至 "+expiry.UTC().Format("2006-01-02 15:04 UTC")+"。请按安装文档更新并重新核对指纹。", "settings")
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Level == "red" && out[j].Level != "red" })
	return out
}
