package web

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestLogScopeAndFailureLink(t *testing.T) {
	s, ts, admin := coreFixture(t)
	admin.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	reader := makeBrowser(t, ts)
	reader.csrf = parse(t, reader.call(200, "POST", "/api/login", credential{User: "reader", Password: testPW}))["csrf"].(string)
	job := secure.Random(16)
	st := appliance.Status{RootLocked: true, TrustedSources: true, Enrolled: true}
	st.Report.Status, st.Report.ID = "error", job
	s.maintenance.record(st)
	list := s.maintenance.appendTo(nil)
	found := false
	for _, a := range list {
		if a.JobID == job && a.App == "events" {
			found = true
		}
	}
	if !found {
		t.Fatal("failed job link missing", list)
	}
	s.audit.system("maintain", "更新失败", "dpkg error 123", job, false)
	s.audit.system("test", "检查连接", "password = should-be-hidden", "", false)
	s.audit.write(Event{User: "reader", Source: "localhost", Action: "移动", Target: "/local/user/reader", Detail: "admin detail"})
	s.audit.record("tester", "local", "主机 · vm", "private-guest", true)
	for _, path := range []string{"/api/logs?view=system", "/api/logs?view=sources", "/api/host?op=logs&name=ssh.service", "/api/system?view=history"} {
		reader.call(403, "GET", path, nil)
	}
	for _, path := range []string{"/api/logs?view=user", "/api/events"} {
		data := reader.call(200, "GET", path, nil)
		var rows []Event
		if json.Unmarshal(data, &rows) != nil || len(rows) == 0 {
			t.Fatal(path)
		}
		for _, ev := range rows {
			if ev.System || ev.User != "reader" || ev.Detail != "" || ev.JobID != "" {
				t.Fatal("unauthorized log data", ev)
			}
		}
	}
	user := string(admin.call(200, "GET", "/api/logs?view=user", nil))
	if strings.Contains(user, job) || !strings.Contains(user, "private-guest") || !strings.Contains(user, "移动") {
		t.Fatal("user scope")
	}
	system := string(admin.call(200, "GET", "/api/logs?view=system", nil))
	for _, v := range []string{"dpkg error 123", job, "private-guest", secure.HiddenDiagnostic} {
		if !strings.Contains(system, v) {
			t.Fatal("missing system entry", v)
		}
	}
	file, e := os.ReadFile(s.audit.file)
	if e != nil || strings.Contains(system+string(file), "should-be-hidden") || strings.Contains(string(file), testPW) {
		t.Fatal("exposed secret", e)
	}
}

func TestLogbookLinksPreserveSubmissionsAndSanitizeResults(t *testing.T) {
	now := time.Now()
	before := now.Add(-time.Second)
	id := secure.Random(16)
	stopID := secure.Random(16)
	plain := []Event{
		{User: "administrator", Time: before, JobID: id, Action: "系统 · check", OK: true},
		{User: "system", System: true, Time: now, JobID: id, Action: "上一次系统维护失败"},
	}
	hidden := "password=private"
	job := appliance.Report{Status: "error", Kind: "daily", Finished: &now, Message: hidden, Plan: &appliance.PackagePlan{Owner: hidden}}
	job.ID = id
	job.Details = []string{hidden}
	stopped := appliance.Report{Status: "stopped", Finished: &before}
	stopped.ID = stopID
	rows := withMaintenance(plain, []appliance.Report{job, job, stopped})
	if len(rows) != 3 || rows[0].JobID != id || rows[0].Target != secure.HiddenDiagnostic || !rows[1].Stopped || !rows[2].OK || rows[2].User != "administrator" {
		t.Fatal(rows)
	}
	out, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(out), hidden) {
		t.Fatal("private data in job log")
	}
}

func TestLogbookUnlocksBeforeNotification(t *testing.T) {
	a := audit{file: t.TempDir() + "/events"}
	delivered := 0
	a.event = func(ev Event) {
		if !a.mu.TryLock() {
			t.Fatal("inbox delivery holds the journal lock")
		}
		a.mu.Unlock()
		delivered++
		onDisk := audit{file: a.file}
		if err := onDisk.load(); err != nil || len(onDisk.recent) != 1 || onDisk.recent[0] != ev {
			t.Fatalf("event not journaled before delivery: %v", err)
		}
		a.system("notifier", "delivery", "local", "", true)
	}
	a.record("alice", "local", "登录", "", true)
	if delivered != 1 || len(a.recent) != 2 || !a.recent[1].System {
		t.Fatal("unexpected callback recursion or missing entry")
	}
}

func TestRejectedStorageAndPowerActions(t *testing.T) {
	s, _, b := configuredCoreFixture(t, true)
	b.call(401, "POST", "/api/host", map[string]any{"request": map[string]string{"op": "destroy", "name": "sample", "token": "private-storage-token"}, "password": "private-confirm"})
	func() {
		s.writeGate.RLock()
		defer s.writeGate.RUnlock()
		b.call(400, "POST", "/api/power", map[string]string{"action": "reboot", "confirm": "REBOOT"})
	}()
	results := b.call(200, "GET", "/api/logs?view=system", nil)
	var events []Event
	if err := json.Unmarshal(results, &events); err != nil || strings.Contains(string(results), "private-") {
		t.Fatal("unexpected result", err)
	}
	var storage, power, notice bool
	for _, row := range events {
		if row.User != "tester" || row.OK {
			continue
		}
		switch row.Action {
		case "主机 · destroy":
			storage = row.Target == "存储操作未授权" && row.Detail == "身份验证未通过，操作未执行"
		case "系统 · reboot":
			power = strings.Contains(row.Detail, "未完成")
		}
	}
	rows, _ := s.inbox.Inbox("tester", true, 30)
	for _, row := range rows {
		if row.Title == "重启请求未执行" {
			notice = true
		}
		if row.Title == "系统即将重启" {
			t.Fatal("failed reboot was announced as pending")
		}
	}
	if !storage || !power || !notice {
		t.Fatalf("storage=%v power=%v notice=%v", storage, power, notice)
	}
}

func TestDesktopSettingsAuditPrivacy(t *testing.T) {
	s, _, b := fixture(t, true)
	theme := defaultTheme()
	theme.Name = "private-personal-theme"
	before := len(s.audit.list("tester", true, 200))
	b.call(200, "POST", "/api/theme/preview", theme)
	var pins layout
	if e := json.Unmarshal(b.call(200, "GET", "/api/shortcuts", nil), &pins); e != nil {
		t.Fatal(e)
	}
	if len(s.audit.list("tester", true, 200)) != before {
		t.Fatal("reads or previews logged as changes")
	}
	b.call(200, "PUT", "/api/theme", theme)
	b.call(200, "DELETE", "/api/theme", nil)
	b.call(200, "POST", "/api/shortcuts", shortcutChange{Token: pins.Token, Place: "dock", Action: "add", Item: shortcut{App: "trash"}})
	b.call(409, "POST", "/api/shortcuts", shortcutChange{Token: "private-revision", Place: "desktop", Action: "private-action", Item: shortcut{App: "files", Path: "/local/private-folder"}})
	var labels []string
	for _, ev := range s.audit.logbook("tester", true, false) {
		if strings.HasPrefix(ev.Action, "个人设置 · ") {
			if strings.Contains(ev.Target+ev.Action+ev.Detail, "private-") || strings.Contains(ev.Target+ev.Detail, pins.Token) {
				t.Fatal("private setting logged", ev)
			}
			labels = append(labels, ev.Action)
		}
	}
	if got := strings.Join(labels, "/"); got != "个人设置 · 修改快捷方式/个人设置 · 添加快捷方式/个人设置 · 重置主题/个人设置 · 保存主题" {
		t.Fatal(got)
	}
}
