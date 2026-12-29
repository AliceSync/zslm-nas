package web

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
)

// Keep only messages, never the administrator's identity, key, proxy or
// full list of packages. Observations are not authorization decisions.
type maintenanceAlerts struct {
	mu   sync.RWMutex
	rows []alert
}

func (m *maintenanceAlerts) appendTo(out []alert) []alert {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append(out, m.rows...)
}
func (m *maintenanceAlerts) set(rows []alert) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows = rows
}
func (m *maintenanceAlerts) record(st appliance.Status) {
	var rows []alert
	add := func(level, title, details string) { rows = append(rows, alert{level, title, details, "system"}) }
	if !st.RootLocked {
		add("red", "未能确认 SSH 禁止 root 登录", "请从本机控制台检查受管 SSH 策略与服务，暂时限制远程访问。")
	}
	if !st.TrustedSources {
		add("red", "受管软件源发生变化", "更新已受阻，请核对 Debian 13 发行版签名源与 HTTPS 设置。")
	}
	if !st.Enrolled {
		add("orange", "系统管理员尚未激活", "请在系统管理中完成账户激活。自动维护将在激活后开始。")
	} else if st.Settings.Mode != "off" && st.Timer != "active" {
		add("orange", "自动维护定时器未就绪", "请核对 zslm-nas-maintain.timer 和每日维护策略。")
	}
	switch st.Report.Status {
	case "error":
		add("red", "上一次系统维护失败", "请查看维护结果和系统日志，核对网络、签名索引及软件包状态。")
	case "ok":
		if st.Report.Count > 0 {
			add("orange", fmt.Sprintf("有 %d 个系统包待更新", st.Report.Count), "在系统管理中查看详情，确认备份后安排更新。")
		}
	}
	if st.Reboot {
		add("orange", "更新后需要重启", "请先结束写入、关闭虚拟机，在合适的维护时间重启主机。")
	}
	m.set(rows)
}
func (s *Server) watchMaintenance(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 12*time.Second)
		st, e := s.system(c, appliance.Request{Action: "monitor"})
		cancel()
		if e == nil && st.Enrolled && st.Settings.Schedule.Releases && st.Settings.Schedule.Due(time.Now()) {
			s.checkReleases(ctx, true)
		}
		if e != nil && ctx.Err() == nil {
			s.maintenance.set([]alert{{"orange", "无法确认系统维护状态", "请在系统管理中核对主机代理与更新服务。", "system"}})
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
