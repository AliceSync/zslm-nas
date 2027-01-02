package appliance

import (
	"context"
	"errors"
	"os"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Power is called only after the host agent has excluded storage/VM jobs.
// The same lock serializes a timer firing, a manual update and this request.
func (m *Engine) Power(ctx context.Context, action string) error {
	if !Enabled() {
		return os.ErrPermission
	}
	return m.power(ctx, action)
}
func (m *Engine) power(ctx context.Context, action string) error {
	if action != "reboot" && action != "poweroff" {
		return os.ErrPermission
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	lock, e := m.exclusive()
	if e != nil {
		return e
	}
	defer lock.Close()
	if j, err := m.programState(ctx); err != nil || j.busy() {
		return errors.New("请先核对程序更新任务并等待完成")
	}
	if _, e = os.Stat(m.file("enrolled")); e != nil {
		return os.ErrPermission
	}
	r, e := m.readReport(ctx, true)
	if e != nil || r.Status == "running" || r.Status == "queued" {
		return errors.New("存在未结束的系统维护，请稍后再试")
	}
	for _, unit := range []string{manualUnit, "zslm-nas-maintain@daily.service"} {
		state, e := m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", unit)
		if e != nil || state != "inactive" && state != "failed" {
			return errors.New("维护服务忙或状态未知")
		}
	}
	// A volatile boot marker prevents a timer race between releasing the
	// maintenance lock and systemd actually stopping the services.
	if e = secure.Replace(m.path("/run/zslm-nas-agent/power-pending"), []byte(action+"\n")); e != nil {
		return e
	}
	if _, e = m.quick(ctx, systemctl, "--no-block", action); e != nil {
		_ = os.Remove(m.path("/run/zslm-nas-agent/power-pending"))
	}
	return e
}
func (m *Engine) stopping() bool {
	_, e := os.Lstat(m.path("/run/zslm-nas-agent/power-pending"))
	return !errors.Is(e, os.ErrNotExist)
}
