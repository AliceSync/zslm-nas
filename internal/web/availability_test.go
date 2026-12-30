package web

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/host"
)

// All failures are injected into an isolated new state directory. A damaged
// optional component must neither reopen setup nor prevent ordinary login.
func TestOptionalServicesFailIndependently(t *testing.T) {
	root := t.TempDir()
	vol := filepath.Join(root, "mnt")
	if err := os.MkdirAll(filepath.Join(vol, "local/data"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{testComponent: fixtureComponent, Dir: root, Volumes: vol, Host: host.NewDemo(vol)}
	s, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	ts := httptest.NewTLSServer(s)
	owner := makeBrowser(t, ts)
	creds := credential{User: "north", Password: testPW}
	owner.call(200, "POST", "/api/setup", creds)
	ts.Close()
	s.Close()
	if e = os.Remove(filepath.Join(root, "reports")); e != nil {
		t.Fatal(e)
	}
	broken := []string{"queue.json", "app-jobs.json", "reports", "notifications/history.json"}
	bad := []byte("{broken state")
	for _, p := range broken {
		if e = os.WriteFile(filepath.Join(root, p), bad, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = syscall.Mkfifo(filepath.Join(root, "audit.jsonl.1"), 0600); e != nil {
		t.Fatal(e)
	}
	cfg.LinkUnavailable = true
	s, e = New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	ts = httptest.NewTLSServer(s)
	owner = makeBrowser(t, ts)
	if parse(t, owner.call(200, "GET", "/api/session", nil))["setup"] == true {
		t.Fatal("setup reopened")
	}
	owner.csrf = parse(t, owner.call(200, "POST", "/api/login", creds))["csrf"].(string)
	info := owner.call(200, "GET", "/api/overview", nil)
	warnings := []string{"云服务已暂停", "存储扫描工具已暂停", "通知历史已转为临时记录", "审计记录无法完整读取"}
	if s.extra != nil {
		warnings = append(warnings, "下载服务已暂停", "定时应用已暂停")
	}
	for _, warning := range warnings {
		if !bytes.Contains(info, []byte(warning)) {
			t.Error("missing", warning)
		}
	}
	owner.call(400, "GET", "/api/plugins", nil)
	if s.extra != nil {
		owner.call(400, "GET", "/api/downloads", nil)
	} else {
		owner.call(404, "GET", "/api/downloads", nil)
	}
	owner.call(200, "GET", "/api/files?path=/local", nil)
	owner.call(200, "GET", "/api/notifications", nil)
	ts.Close()
	s.Close()
	for _, p := range broken {
		got, e := os.ReadFile(filepath.Join(root, p))
		if e != nil || !bytes.Equal(bad, got) {
			t.Errorf("rewrote %s: %v", p, e)
		}
	}
	if e = os.WriteFile(filepath.Join(root, "policy.json"), bad, 0600); e != nil {
		t.Fatal(e)
	}
	if unsafe, e := New(cfg); e == nil {
		unsafe.Close()
		t.Fatal("accepted corrupt identity store")
	}
}
