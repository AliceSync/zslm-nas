package appliance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	systemctl  = "/usr/bin/systemctl"
	aptGet     = "/usr/bin/apt-get"
	manualUnit = "zslm-nas-maintain@manual.service"
)

type Package struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}
type Report struct {
	Plan     *PackagePlan `json:"plan,omitempty"`
	Status   string       `json:"status"`
	Kind     string       `json:"kind"`
	Driver   string       `json:"driver,omitempty"`
	Started  time.Time    `json:"started"`
	Finished *time.Time   `json:"finished,omitempty"`
	Message  string       `json:"message"`
	Count    int          `json:"count"`
	Pending  []Package    `json:"pending"`
	Changed  int          `json:"changed"`
	Reboot   bool         `json:"reboot"`
	BootID   string       `json:"bootId"`
}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}
func (m *Engine) report(r Report) error { return secure.Save(m.file("updates.json"), r) }
func (m *Engine) enqueue(r Request) error {
	if !slices.Contains([]string{"check", "upgrade", "driver", "package-plan", "package-apply"}, r.Action) {
		return os.ErrPermission
	}
	if r.Action == "package-plan" {
		if _, e := newPackagePlan(r); e != nil {
			return e
		}
	} else if len(r.Selection.Names) > 0 || r.Selection.Upgrade || (r.Action != "package-apply" && r.PlanID != "") {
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
	if prev.BootID == j.BootID && prev.Status == "queued" && j.Started.Sub(prev.Started) < 3*time.Minute {
		return errors.New("已有维护任务等待执行")
	}
	switch r.Action {
	case "package-plan":
		j.Plan, e = newPackagePlan(r)
	case "package-apply":
		j.Plan, e = prev.applyPlan(r, j.Started)
	}
	if e != nil {
		return e
	}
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
		if len(m) != 4 || !packageID.MatchString(m[1]) || m[2] != "" && !packageVersion.MatchString(m[2]) || !packageVersion.MatchString(m[3]) || m[1] == "zslm-nas" || m[1] == "zslm-nas-server" {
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
		"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "Acquire::Check-Date=true",
		"-o", "APT::Get::allow-Downgrades=false", "-o", "APT::Get::allow-change-held-packages=false",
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
			unit = "zslm-nas-maintain@daily.service"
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

const zfsGenerator = "/etc/systemd/system-generators/zfs-mount-generator"
const zfsCondition = "[Unit]\nConditionPathExists=!/etc/zslm-nas/appliance\n"

var zfsUnits = []string{"zfs-import-cache", "zfs-import-scan", "zfs-mount", "zfs-mount@", "zfs-share"}

// ZFSRestricted checks the local controls installed before zfsutils-linux
// can run its package scripts. The module loader remains enabled.
func (m *Engine) ZFSRestricted() bool {
	generator := m.path(zfsGenerator)
	st, err := os.Lstat(generator)
	if err != nil || st.Mode()&os.ModeSymlink == 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return false
	}
	if target, err := os.Readlink(generator); err != nil || target != "/dev/null" {
		return false
	}
	for _, unit := range zfsUnits {
		p := m.path("/etc/systemd/system/" + unit + ".service.d")
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return false
		}
		// Another local override could reset the entire condition list.
		entries, err := os.ReadDir(p)
		if err != nil {
			return false
		}
		for _, entry := range entries {
			if name := entry.Name(); strings.HasSuffix(name, ".conf") && name != "90-zslm-nas.conf" {
				return false
			}
		}
		value, err := trustedConfig(p + "/90-zslm-nas.conf")
		if err != nil || string(value) != zfsCondition {
			return false
		}
	}
	return true
}

func (m *Engine) checkStorageUpgrade(changes []Package) error {
	for _, p := range changes {
		if strings.HasPrefix(p.Name, "zfs") {
			if !m.ZFSRestricted() {
				return errors.New("ZFS 自动导入保护配置异常，已停止安装。请检查 systemd 配置")
			}
			break
		}
	}
	return nil
}

func (m *Engine) runUpdate(ctx context.Context, job *Report, cfg Settings) error {
	if _, e := m.apt(ctx, "--error-on=any", "update"); e != nil {
		return fmt.Errorf("刷新签名索引失败，未使用旧索引安装。%w", e)
	}
	upgrade := []string{"--with-new-pkgs", "upgrade"}
	doUpgrade := job.Kind == "upgrade" || job.Kind == "daily" && cfg.Mode == "auto"
	var tasks [][]string
	if job.Kind == "package-plan" || job.Kind == "package-apply" {
		action, changes, e := m.selectedAction(ctx, job.Plan)
		if e != nil {
			return e
		}
		if err := m.checkStorageUpgrade(changes); err != nil {
			return err
		}
		if job.Kind == "package-plan" {
			job.Plan.reviewed(changes, time.Now().UTC())
			return nil
		}
		if !time.Now().Before(job.Plan.Until) || !slices.Equal(changes, job.Plan.Changes) {
			return errChangedPlan
		}
		tasks = append(tasks, action)
	}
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
		if job.Kind == "package-apply" && (!time.Now().Before(job.Plan.Until) || !slices.Equal(list, job.Plan.Changes)) {
			return errChangedPlan
		}
		if len(list) == 0 {
			continue
		}
		if err := m.checkStorageUpgrade(list); err != nil {
			return err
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
			if strings.HasPrefix(p.Name, "linux-image-") || strings.HasPrefix(p.Name, "firmware-") || strings.HasSuffix(p.Name, "-microcode") || strings.HasSuffix(p.Name, "-dkms") {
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
		if !m.scheduleMatches(cfg.Schedule) {
			return errors.New("维护时段与配置不符，已暂停自动维护")
		}
		if _, e := os.Stat(m.file("enrolled")); e != nil {
			return nil
		}
	} else if kind == "manual" {
		if !sameBoot || prev.Status != "queued" || now.Sub(prev.Started) > 3*time.Minute || now.Before(prev.Started) {
			return errors.New("缺少本次启动内的有效维护任务")
		}
		if !slices.Contains([]string{"check", "upgrade", "driver", "package-plan", "package-apply"}, prev.Kind) {
			return os.ErrPermission
		}
		job.Kind, job.Driver, job.Plan = prev.Kind, prev.Driver, prev.Plan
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
	if job.Kind == "package-plan" && e == nil {
		job.Message = fmt.Sprintf("预计变更 %d 个软件包。请在 10 分钟内确认计划。", len(job.Plan.Changes))
	}
	if job.Kind == "package-apply" || e != nil {
		job.Plan = nil
	}
	if e != nil {
		job.Message = e.Error()
		job.Status = "error"
	}
	if saveErr := m.report(job); saveErr != nil {
		return saveErr
	}
	return e
}
