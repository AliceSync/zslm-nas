package appliance

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const timerUnit = "zslm-nas-maintain.timer"
const timerPath = "/etc/systemd/system/" + timerUnit + ".d/20-schedule.conf"

type Schedule struct {
	ReleaseAt string   `json:"releaseAt"`
	At        string   `json:"at"`
	Days      []string `json:"days"`
	Releases  bool     `json:"releases"`
}

var week = []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

func defaultSchedule() Schedule {
	return Schedule{At: "03:30", ReleaseAt: "04:30", Days: slices.Clone(week)}
}

func (s Schedule) normalized() (Schedule, error) {
	if s.At == "" {
		s.At = "03:30"
	}
	if s.Days == nil {
		s.Days = slices.Clone(week)
	}
	if s.ReleaseAt == "" {
		s.ReleaseAt = "04:30"
	}
	release, e := time.Parse("15:04", s.ReleaseAt)
	if e != nil || release.Format("15:04") != s.ReleaseAt {
		return s, errors.New("请设置作死Nas 每日检查时间（24 小时制）")
	}
	when, err := time.Parse("15:04", s.At)
	if err != nil || when.Format("15:04") != s.At || len(s.Days) == 0 || len(s.Days) > 7 {
		return s, errors.New("请设置维护日期和 24 小时制时间")
	}
	var days []string
	for _, d := range week {
		if slices.Contains(s.Days, d) {
			days = append(days, d)
		}
	}
	if len(days) != len(s.Days) {
		return s, errors.New("维护日期无效或重复")
	}
	s.Days = days
	return s, nil
}

// Due checks the appliance clock, regardless of the browser's time zone.
// A missed window never starts an installation during the next boot.
func (s Schedule) Due(now time.Time) bool {
	return now.Format("15:04") == s.At && slices.Contains(s.Days, now.Format("Mon"))
}

// The NAS updater checks release metadata only. It is independent of
// the systemd timer, selected weekdays and Debian installation policy.
func (s Schedule) ReleaseDue(now time.Time) bool {
	return s.Releases && now.Format("15:04") >= s.ReleaseAt
}
func (s Schedule) calendar() string {
	return "[Timer]\nOnCalendar=\nOnCalendar=" + strings.Join(s.Days, ",") + " *-*-* " + s.At + ":00\n"
}
func (s Schedule) sameTime(other Schedule) bool {
	return s.At == other.At && slices.Equal(s.Days, other.Days)
}
func (m *Engine) scheduleMatches(s Schedule) bool {
	raw, e := trustedConfig(m.path(timerPath))
	if os.IsNotExist(e) {
		return s.sameTime(defaultSchedule())
	}
	return e == nil && string(raw) == s.calendar()
}

func (m *Engine) reloadTimer() error {
	ctx := context.Background()
	if _, e := m.quick(ctx, systemctl, "daemon-reload"); e != nil {
		return e
	}
	_, e := m.quick(ctx, systemctl, "restart", timerUnit)
	return e
}

// Both the drop-in and the effective schedule must match the committed
// setting. Do not silently replace an operator's unrelated unit contents.
func (m *Engine) saveSettings(old, cfg Settings) error {
	if old.Schedule.sameTime(cfg.Schedule) {
		return secure.Save(m.file("system.json"), cfg)
	}
	if !m.scheduleMatches(old.Schedule) {
		return errors.New("维护计划文件已被外部修改，请先核对 " + timerPath)
	}
	path := m.path(timerPath)
	previous, e := trustedConfig(path)
	missing := os.IsNotExist(e)
	if !missing && e != nil {
		return e
	}
	if e = publicFile(path, []byte(cfg.Schedule.calendar())); e != nil {
		return e
	}
	if e = m.reloadTimer(); e == nil {
		if e = secure.Save(m.file("system.json"), cfg); e == nil {
			return nil
		}
	}
	var undo error
	if missing {
		undo = os.Remove(path)
	} else {
		undo = publicFile(path, previous)
	}
	if undo != nil || m.reloadTimer() != nil {
		return errors.New("维护计划无法恢复，请核对系统定时器和配置文件")
	}
	return errors.New("未能保存维护计划，已恢复原设置")
}
