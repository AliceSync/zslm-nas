package web

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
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
	add := func(level, title, details string) {
		rows = append(rows, alert{Level: level, Title: title, Detail: details, App: "system"})
	}
	if !st.RootLocked {
		add("red", "未能确认 SSH 禁止 root 登录", "请从本机控制台检查受管 SSH 策略与服务，暂时限制远程访问。")
		rows[len(rows)-1].Tab = "ssh"
	}
	if !st.TrustedSources {
		add("red", "受管软件源发生变化", "更新已受阻，请核对 Debian 13 发行版签名源与 HTTPS 设置。")
	}
	if !st.Enrolled {
		add("orange", "系统管理员尚未激活", "请在系统设置中完成账户激活。自动维护将在激活后开始。")
		rows[len(rows)-1].Tab = "ssh"
	} else if st.Settings.Mode != "off" && st.Timer != "active" {
		add("orange", "自动维护定时器未就绪", "请核对 zslm-nas-maintain.timer 和每日维护策略。")
	}
	switch st.Report.Status {
	case "error":
		add("red", "上一次系统维护失败", "打开对应维护记录，查看出错阶段和软件包管理器输出。")
		if secure.Hex(st.Report.ID, 16) {
			rows[len(rows)-1].App = "events"
			rows[len(rows)-1].JobID = st.Report.ID
		}
	case "ok":
		if st.Report.Count > 0 {
			add("orange", fmt.Sprintf("有 %d 个系统包待更新", st.Report.Count), "在系统设置中查看详情，确认备份后安排更新。")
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
			s.maintenance.set([]alert{{Level: "orange", Title: "无法确认系统维护状态", Detail: "请在系统设置中核对主机代理与更新服务。", App: "system"}})
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Combine submitted operations with authoritative terminal reports. A job
// may have finished between two alert polls, or while the desktop was down.
// No plan, session, command output or credential is copied to the log.
func (s *Server) systemLog(ctx context.Context, user string) []Event {
	rows := s.audit.logbook(user, true, true)
	if !s.managed {
		return rows
	}
	probe, done := context.WithTimeout(ctx, 4*time.Second)
	defer done()
	st, err := s.osCall(probe, "history", user)
	if err != nil {
		return rows
	}
	return withMaintenance(rows, st.History)
}

func withMaintenance(rows []Event, history []appliance.Report) []Event {
	seen := map[string]bool{}
	var out []Event
	for _, job := range history {
		if !secure.Hex(job.ID, 16) || job.Finished == nil || job.Finished.IsZero() || seen[job.ID] {
			continue
		}
		var action string
		switch job.Status {
		case "ok":
			action = "系统维护完成"
		case "stopped":
			action = "系统维护已停止"
		case "error":
			action = "系统维护失败"
		default:
			continue
		}
		seen[job.ID] = true
		source := "手动维护"
		if job.Kind == "daily" {
			source = "自动维护"
		}
		out = append(out, Event{Time: *job.Finished, System: true, Source: source, Action: action, User: "system",
			Target: auditField(secure.Diagnostic(job.Message), 1024), JobID: job.ID, Stopped: job.Status == "stopped", OK: job.Status == "ok"})
	}
	if len(out) == 0 {
		return rows
	}
	for _, ev := range rows {
		// The generic alert is retained in the audit file and as fallback
		// after the corresponding detailed record rolls out of history.
		if !ev.System || !seen[ev.JobID] || ev.Action != "上一次系统维护失败" {
			out = append(out, ev)
		}
	}
	slices.SortStableFunc(out, func(a, b Event) int { return b.Time.Compare(a.Time) })
	return out[:min(len(out), 2048)]
}
