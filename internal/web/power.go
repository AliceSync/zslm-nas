package web

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/host"
)

// A pending request may coexist with downloads of existing files, but must
// not race a file mutation, an app action, WebDAV PUT, or a new host task.
func (s *Server) power(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if !s.managed || !a.Admin {
		return nil, os.ErrPermission
	}
	var in struct {
		Action  string `json:"action"`
		Confirm string `json:"confirm"`
		Watch   string `json:"watch,omitempty"`
	}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	if in.Action != "reboot" && in.Action != "poweroff" {
		return nil, os.ErrPermission
	}
	if in.Confirm != strings.ToUpper(in.Action) {
		return nil, errors.New("请输入正确的电源确认短语")
	}
	if err := s.alive(a); err != nil {
		return nil, err
	}
	if !s.writeGate.TryLock() {
		return nil, errors.New("还有未完成的操作，请稍后再试")
	}
	defer s.writeGate.Unlock()
	if s.stopping {
		return nil, errors.New("系统即将停止")
	}
	if _, ok := s.valid(a.ID, false); !ok {
		return nil, errExpired
	}
	for _, t := range s.downloads.List("", true) {
		if t.Status == "waiting" || t.Status == "running" {
			return nil, errors.New("请等待或取消所有下载任务")
		}
	}
	for _, p := range s.pluginStatus() {
		if p.Status == "running" {
			return nil, errors.New("请等待存储工具结束扫描")
		}
	}
	watching := !s.demo && in.Action == "reboot" && in.Watch != ""
	if watching {
		if err := s.reboot.arm(in.Watch); err != nil {
			return nil, err
		}
	}
	_, err := s.host.Do(r.Context(), host.Request{Op: "power", Action: in.Action, Confirm: in.Confirm, Owner: a.ID})
	s.audit.record(a.User, ip(r), "系统 · "+in.Action, "", err == nil)
	if err != nil && watching {
		s.reboot.clear()
	}
	if err == nil && !s.demo {
		s.stopping = true
	}
	return success, err
}
