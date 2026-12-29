package appliance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/AliceSync/go-nas/internal/secure"
)

const (
	systemctl  = "/usr/bin/systemctl"
	aptGet     = "/usr/bin/apt-get"
	manualUnit = "go-nas-maintain@manual.service"
)

type Package struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}
type Report struct {
	Status   string     `json:"status"`
	Kind     string     `json:"kind"`
	Driver   string     `json:"driver,omitempty"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	Message  string     `json:"message"`
	Count    int        `json:"count"`
	Pending  []Package  `json:"pending"`
	Changed  int        `json:"changed"`
	Reboot   bool       `json:"reboot"`
	BootID   string     `json:"bootId"`
}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}
func (m *Engine) report(r Report) error { return secure.Save(m.file("updates.json"), r) }
func (m *Engine) enqueue(r Request) error {
	if r.Action != "check" && r.Action != "upgrade" && r.Action != "driver" {
		return os.ErrPermission
	}
	if r.Action == "driver" {
		if e := validDrivers([]string{r.Driver}); e != nil {
			return e
		}
	} else if r.Driver != "" {
		return os.ErrPermission
	}
	if !m.trusted() {
		return errors.New("系统源与 Debian 13 受管 HTTPS 配置不一致，已阻止更新")
	}
	lock, e := m.exclusive()
	if e != nil {
		return e
	}
	defer lock.Close()
	if e := m.noTrial(); e != nil {
		return e
	}
	if m.stopping() {
		return errors.New("系统即将停止")
	}
	active, e := m.quick(context.Background(), systemctl, "show", "--property=ActiveState", "--value", manualUnit)
	if e != nil || active != "inactive" && active != "failed" {
		return errors.New("更新服务正在运行或状态未知")
	}
	var prev Report
	if err := secure.Load(m.file("updates.json"), &prev); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	j := Report{Status: "queued", Kind: r.Action, Driver: r.Driver, Started: time.Now().UTC(), BootID: bootID(), Message: "等待系统执行"}
	j.Reboot = prev.Reboot && prev.BootID == j.BootID
	if e = m.report(j); e != nil {
		return e
	}
	if _, e = m.quick(context.Background(), systemctl, "start", "--no-block", manualUnit); e != nil {
		j.Status = "error"
		j.Message = "无法启动更新服务"
		_ = m.report(j)
		return e
	}
	return nil
}

var changeLine = regexp.MustCompile(`^Inst ([a-z0-9][a-z0-9+.:_-]*)(?: \[([^] ]+)\])? \(([^() ]+)(?: |\))`)

func parsePlan(s string) ([]Package, error) {
	list := []Package{}
	for _, v := range strings.Split(s, "\n") {
		if strings.HasPrefix(v, "Remv ") || strings.HasPrefix(v, "Purg ") {
			return nil, errors.New("更新计划涉及删除软件包，已拒绝")
		}
		if !strings.HasPrefix(v, "Inst ") {
			continue
		}
		m := changeLine.FindStringSubmatch(v)
		if len(m) != 4 {
			return nil, errors.New("不能识别更新计划，未执行安装")
		}
		list = append(list, Package{m[1], m[2], m[3]})
	}
	return list, nil
}
func (m *Engine) apt(ctx context.Context, args ...string) (string, error) {
	if !m.trusted() {
		return "", errors.New("更新源已改变，拒绝执行")
	}
	fixed := []string{"-o", "Dir::Etc::sourcelist=" + source, "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::AllowUnauthenticated=false",
		"-o", "Acquire::AllowInsecureRepositories=false", "-o", "Acquire::AllowDowngradeToInsecureRepositories=false", "-o", "Acquire::Check-Valid-Until=true",
		"-o", "Acquire::https::Verify-Peer=true", "-o", "Acquire::https::Verify-Host=true", "-o", "Acquire::https::AllowRedirect=false",
		"-o", "Acquire::Retries=2", "-o", "Acquire::https::Timeout=45", "-o", "DPkg::Lock::Timeout=120", "-o", "Dpkg::Options::=--force-confold",
		"--no-install-recommends", "--no-remove", "-q"}
	return m.run(ctx, 2*time.Hour, nil, aptGet, append(fixed, args...)...)
}
func (m *Engine) plan(ctx context.Context, action []string) ([]Package, error) {
	s, e := m.apt(ctx, append([]string{"-s"}, action...)...)
	if e != nil {
		return nil, e
	}
	return parsePlan(s)
}

// Report a stale queue entry or interrupted worker rather than leaving the
// browser stuck in "running" after reboot. The actual maintenance path uses
// a separate process lock, including during unattended installation.
func (m *Engine) currentReport(ctx context.Context) (Report, error) {
	var r Report
	e := secure.Load(m.file("updates.json"), &r)
	if errors.Is(e, os.ErrNotExist) {
		return Report{}, nil
	}
	if e != nil {
		return Report{}, e
	}
	if r.Status != "queued" && r.Status != "running" {
		return r, nil
	}
	expired := r.BootID != bootID()
	if !expired && time.Since(r.Started) > 3*time.Minute {
		unit := manualUnit
		if r.Kind == "daily" {
			unit = "go-nas-maintain@daily.service"
		}
		state, e := m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", unit)
		if e == nil && (state == "failed" || state == "inactive") {
			expired = true
		}
	}
	if expired {
		r.Status = "error"
		r.Message = "上次维护未正常结束。请先核对 dpkg 与 APT 日志，再重新检查。"
	}
	return r, nil
}

func (m *Engine) runUpdate(ctx context.Context, job *Report, cfg Settings) error {
	if _, e := m.apt(ctx, "--error-on=any", "update"); e != nil {
		return fmt.Errorf("刷新签名索引失败，未使用旧索引安装。%w", e)
	}
	upgrade := []string{"--with-new-pkgs", "upgrade"}
	doUpgrade := job.Kind == "upgrade" || job.Kind == "daily" && cfg.Mode == "auto"
	var tasks [][]string
	if doUpgrade {
		tasks = append(tasks, upgrade)
	}
	if job.Kind == "driver" {
		if e := validDrivers([]string{job.Driver}); e != nil {
			return e
		}
		tasks = append(tasks, []string{"install", job.Driver})
	} else if doUpgrade && len(cfg.Drivers) > 0 {
		// Driver IDs come from a controlled list and an explicit opt-in. A
		// hardware match alone never authorizes installing a firmware package.
		if e := validDrivers(cfg.Drivers); e != nil {
			return e
		}
		tasks = append(tasks, append([]string{"install"}, cfg.Drivers...))
	}
	for _, action := range tasks {
		list, e := m.plan(ctx, action)
		if e != nil {
			return e
		}
		if len(list) == 0 {
			continue
		}
		job.Message = fmt.Sprintf("准备安装 %d 个软件包", len(list))
		if e = m.report(*job); e != nil {
			return e
		}
		if _, e = m.apt(ctx, append([]string{"-y"}, action...)...); e != nil {
			return fmt.Errorf("安装返回错误，部分软件可能已更新。请查阅 APT 与 dpkg 日志。%w", e)
		}
		job.Changed += len(list)
		for _, p := range list {
			if strings.HasPrefix(p.Name, "linux-image-") || strings.HasPrefix(p.Name, "firmware-") || strings.HasSuffix(p.Name, "-microcode") {
				job.Reboot = true
			}
		}
	}
	list, e := m.plan(ctx, upgrade)
	if e != nil {
		return e
	}
	job.Count = len(list)
	job.Pending = list[:min(len(list), 200)]
	return nil
}
func (m *Engine) Maintain(ctx context.Context, kind string) error {
	if os.Geteuid() != 0 || !Enabled() || kind != "daily" && kind != "manual" {
		return os.ErrPermission
	}
	return m.maintain(ctx, kind)
}
func (m *Engine) maintain(ctx context.Context, kind string) error {
	var lock *os.File
	var err error
	for tries := 0; tries < 50; tries++ {
		lock, err = m.exclusive()
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if e := m.noTrial(); e != nil {
		return e
	}
	if m.stopping() {
		return nil
	}
	cfg, e := m.settings()
	if e != nil {
		return e
	}
	now := time.Now().UTC()
	prev := Report{}
	if e = secure.Load(m.file("updates.json"), &prev); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	sameBoot := prev.BootID == bootID()
	job := Report{Kind: kind, Started: now, BootID: bootID()}
	if kind == "daily" {
		if cfg.Mode == "off" || prev.Status == "queued" && sameBoot && now.Sub(prev.Started) < 3*time.Minute {
			return nil
		}
		if _, e := os.Stat(m.file("enrolled")); e != nil {
			return nil
		}
	} else if kind == "manual" {
		if !sameBoot || prev.Status != "queued" || now.Sub(prev.Started) > 3*time.Minute || now.Before(prev.Started) {
			return errors.New("缺少本次启动内的有效维护任务")
		}
		if prev.Kind != "check" && prev.Kind != "upgrade" && prev.Kind != "driver" {
			return os.ErrPermission
		}
		job.Kind, job.Driver = prev.Kind, prev.Driver
	} else {
		return os.ErrPermission
	}
	job.Reboot = sameBoot && prev.Reboot
	job.Status = "running"
	job.Message = "核对 Debian 软件源和签名索引"
	if e = m.report(job); e != nil {
		return e
	}
	e = m.runUpdate(ctx, &job, cfg)
	finish := time.Now().UTC()
	job.Finished = &finish
	job.Message = fmt.Sprintf("本次安装 %d 项，仍有 %d 项可更新", job.Changed, job.Count)
	job.Status = "ok"
	if e != nil {
		job.Message = e.Error()
		job.Status = "error"
	}
	if saveErr := m.report(job); saveErr != nil {
		return saveErr
	}
	return e
}
