package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestFileActivityIsPersonal(t *testing.T) {
	s, _, b := fixture(t, true)
	for _, action := range []string{"文件 · move", "文件 · copy", "文件 · purge", "文件 · restore", "上传文件", "取消分块上传"} {
		s.audit.record("tester", "test.remote", action, "/local/a", true)
	}
	s.audit.record("another", "source", "上传文件", "/local/other", true)
	s.audit.record("tester", "test.remote", "登录", "/local/hidden", true)
	raw := b.call(200, "GET", "/api/activity", nil)
	var items []fileEvent
	if json.Unmarshal(raw, &items) != nil || len(items) != 6 || items[0].Action != "取消上传" || items[5].Action != "移动或重命名" {
		t.Fatalf("%s", raw)
	}
	for _, part := range []string{"test.remote", "other", "hidden", "source", "tester", "jobId"} {
		if strings.Contains(string(raw), part) {
			t.Fatal("private field in file feed", part)
		}
	}
}

func TestFileActivityRechecksRestrictedChild(t *testing.T) {
	s, _, admin := coreFixture(t)
	admin.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "reader", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	const restricted = "/local/user/reader/private"
	s.audit.record("reader", "source", "文件 · move", "/local/user/reader/a → "+restricted, true)
	if rows := s.recentFiles("reader"); len(rows) != 1 || !strings.Contains(rows[0].Target, restricted) {
		t.Fatal(rows)
	}
	if err := s.store.Update(func(st *model.State) error {
		st.Rules = append(st.Rules, model.Rule{Path: restricted, Subject: "user:reader", Deny: model.Browse})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !s.store.Snapshot().Can("reader", "/local/user/reader", model.Browse) {
		t.Fatal("parent must remain visible")
	}
	if rows := s.recentFiles("reader"); len(rows) != 1 || rows[0].Target != "目录权限已变更" {
		t.Fatal(rows)
	}
}
