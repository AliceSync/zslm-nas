package appliance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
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
	Operation string    `json:"operation,omitempty"`
	Targets   []string  `json:"targets,omitempty"`
	Checked   time.Time `json:"checked,omitzero"`
	Snapshot  string    `json:"snapshot,omitempty"`
	Progress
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
	zfsNote  string       // appended to the final report, separate from APT success
}

func (r *Report) inherit(prev Report) {
	r.Reboot = prev.Reboot && prev.BootID == r.BootID
	r.Count, r.Pending, r.Checked, r.Snapshot = prev.Count, prev.Pending, prev.Checked, prev.Snapshot
}
func rebootPackage(name string) bool {
	name = nativeName(name)
	return strings.HasPrefix(name, "linux-image-") || strings.HasPrefix(name, "firmware-") || strings.HasSuffix(name, "-microcode") || strings.HasSuffix(name, "-dkms")
}
func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}
func (m *Engine) report(r Report) error { return secure.Save(m.file("updates.json"), r) }
func (m *Engine) enqueue(r Request) error {
	if j, err := m.programState(context.Background()); err != nil || j.busy() {
		return errors.New("程序更新尚未完成，请稍后重试")
	}
	if !slices.Contains([]string{"check", "upgrade", "driver", "package-plan", "package-apply"}, r.Action) {
		return os.ErrPermission
	}
	if r.Action == "package-plan" {
		if _, e := newPackagePlan(r); e != nil {
			return e
		}
	} else if len(r.Selection.Names) > 0 || r.Selection.Upgrade || r.Selection.Remove || (r.Action != "package-apply" && r.PlanID != "") {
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
	prev, err := m.readReport(context.Background(), true)
	if err != nil {
		return err
	}
	j := Report{Progress: Progress{ID: secure.Random(16)}, Status: "queued", Kind: r.Action, Driver: r.Driver, Started: time.Now().UTC(), BootID: bootID(), Message: "等待系统执行"}
	j.inherit(prev)
	if prev.Status == "queued" || prev.Status == "running" {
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
	if j.Plan != nil {
		j.Operation = "install"
		if j.Plan.Selection.Upgrade {
			j.Operation = "upgrade"
		} else if j.Plan.Selection.Remove {
			j.Operation = "remove"
		}
		j.Targets = slices.Clone(j.Plan.Selection.Names)
	}
	if e = m.report(j); e != nil {
		return e
	}
	if _, e = m.quick(context.Background(), systemctl, "start", "--no-block", manualUnit); e != nil {
		return errors.Join(e, m.failJob(&j, "无法启动更新服务，请查看维护服务日志。"))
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
	cfg, err := m.settings()
	if err != nil {
		return "", err
	}
	network := cfg.NetworkProfile()
	if addr := network.APTTransport(""); addr != "" {
		// Keep credentials inside the local proxy adapter. Explicit transport
		// options apply equally to index, preview, download and install.
		for _, proto := range []string{"https", "http"} {
			key := "Acquire::" + proto + "::Proxy"
			fixed = append(fixed, "-o", key+"="+addr, "-o", key+"::deb.debian.org="+network.APTTransport("deb.debian.org"), "-o", key+"::security.debian.org="+network.APTTransport("security.debian.org"))
		}
	}
	if p, _ := ctx.Value(progressKey{}).(*aptProgress); p != nil && m.stoppingJob(p.job.ID) {
		return "", errStopped
	}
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
	return m.readReport(ctx, false)
}

// Callers already holding the lock can reconcile an interrupted task before
// enqueueing its successor. Readers must reload after locking so that a late
// poll cannot replace a completion or a new job.
func (m *Engine) readReport(ctx context.Context, locked bool) (Report, error) {
	var r Report
	e := secure.LoadBounded(m.file("updates.json"), &r, 2<<20)
	if errors.Is(e, os.ErrNotExist) {
		return Report{}, nil
	}
	if e != nil {
		return Report{}, e
	}
	if r.Status != "queued" && r.Status != "running" {
		return r, nil
	}
	r.Stopping = m.stoppingJob(r.ID)
	sameBoot := r.BootID == bootID()
	age := time.Since(r.Started)
	grace := 10 * time.Second
	if r.Status == "running" {
		grace = 40 * time.Second
		if !r.Latest.IsZero() {
			age = time.Since(r.Latest)
		}
	}
	if sameBoot && age >= 0 && age < grace {
		return r, nil
	}
	if !locked {
		lock, err := m.exclusive()
		if err != nil {
			return r, nil
		}
		defer lock.Close()
		return m.readReport(ctx, true)
	}
	msg := "主机重启中断了上次维护。请先核对 dpkg 与 APT 日志，再重新检查。"
	if sameBoot {
		unit := manualUnit
		if r.Kind == "daily" {
			unit = "zslm-nas-maintain@daily.service"
		}
		state, e := m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", unit)
		if e != nil || state != "inactive" && state != "failed" {
			return r, nil
		}
		msg = "维护服务意外停止。请先核对服务日志和 dpkg 状态。"
		if r.Status == "queued" {
			msg = "维护服务未能开始执行。请查看服务日志，修复后重试。"
		}
		r.add(unit + " · " + state)
		if state == "failed" {
			status, err := m.quick(ctx, systemctl, "show", "--property=ExecMainStatus", "--value", unit)
			if n, errNum := strconv.Atoi(status); err == nil && errNum == nil && n >= 0 && n <= 255 {
				r.add(fmt.Sprintf("systemd · ExecMainStatus=%d", n))
			}
		}
	}
	err := m.failJob(&r, msg)
	return r, err
}

// The lock protects the current record and archive as a pair. Losing the
// worker must not leave a reusable preview or an indefinite stop request.
func (m *Engine) failJob(r *Report, message string) error {
	now := time.Now().UTC()
	r.Finished = &now
	r.Latest = now
	r.Status = "error"
	r.Message = message
	r.Plan = nil
	r.Stopping = false
	r.Rate = 0
	r.Worker = ""
	r.add(message)
	if err := m.report(*r); err != nil {
		return err
	}
	return m.archiveReport(*r)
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

// Debian can start zfs-load-module from zfsutils-linux.postinst before DKMS
// has built the module. Retry only the stock loader after a reviewed install.
// Never reload a running module, force a signature or import a pool.
func (m *Engine) activateZFS(ctx context.Context, job *Report) error {
	if job.Kind != "package-apply" || job.Plan == nil || !slices.Contains(job.Plan.Selection.Names, "zfs-dkms") {
		return nil
	}
	module := m.path("/sys/module/zfs")
	if _, err := os.Stat(module); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := m.phase(job, "finish", "检查当前内核的 OpenZFS 模块"); err != nil {
		return err
	}
	if !m.ZFSRestricted() {
		job.zfsNote = "ZFS 自动导入保护异常，已跳过加载"
	} else if path, err := m.quick(ctx, "/usr/sbin/modinfo", "-F", "filename", "zfs"); err != nil || path == "" {
		job.zfsNote = "当前内核未找到 ZFS 模块，请检查内核头文件、DKMS 和待重启的内核更新"
	} else {
		if m.stoppingJob(job.ID) {
			return errStopped
		}
		_, err := m.quick(ctx, systemctl, "start", "zfs-load-module.service")
		st, statErr := os.Stat(module)
		if err != nil || statErr != nil || !st.IsDir() {
			job.zfsNote = "ZFS 模块未确认加载，请检查 zfs-load-module.service 日志和安全启动签名"
		} else {
			job.zfsNote = "当前内核已加载 ZFS 模块"
		}
	}
	job.add(job.zfsNote)
	return nil
}

func (m *Engine) runUpdate(ctx context.Context, job *Report, cfg Settings) error {
	if job.ID == "" {
		job.ID = secure.Random(16)
	}
	p := &aptProgress{engine: m, job: job, group: m.maintenanceGroup()}
	ctx = context.WithValue(ctx, progressKey{}, p)
	if job.Plan != nil && job.Plan.Selection.Remove && (job.Kind == "package-plan" || job.Kind == "package-apply") {
		return m.removePackages(ctx, job)
	}
	job.Route = "系统默认"
	switch p := cfg.NetworkProfile(); {
	case p.APTBroker():
		job.Route = "APT 专用代理"
	case p.APTTransport("") == "DIRECT":
		job.Route = "APT 指定直连"
	case p.Proxy != "":
		job.Route = "系统代理"
	}

	if e := m.phase(job, "index", "核对 Debian 签名并刷新索引"); e != nil {
		return e
	}
	if _, e := m.apt(ctx, "--error-on=any", "update"); e != nil {
		return fmt.Errorf("刷新签名索引失败，未使用旧索引安装。%w", e)
	}
	if e := m.phase(job, "plan", "分析候选版本和依赖"); e != nil {
		return e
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
			if len(changes) == 0 {
				job.Plan = nil
				return nil
			}
			unpacked, err := m.unpackedSize(ctx, changes)
			if err != nil {
				return err
			}
			job.Plan.InstalledBytes = unpacked
			if err = m.checkRoom(0, unpacked, !job.Plan.Selection.Upgrade); err != nil {
				return err
			}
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
	var allocation *os.File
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
		if allocation == nil {
			allocation, e = LockAllocation(m.Dir)
			if e != nil {
				return e
			}
			defer allocation.Close()
		}
		job.Packages = len(list)
		job.Bytes, job.Total = 0, 0
		if e = m.phase(job, "resolve", fmt.Sprintf("核对 %d 个软件包的归档大小", len(list))); e != nil {
			return e
		}
		raw, e := m.apt(ctx, append([]string{"--print-uris", "--download-only", "--assume-yes"}, action...)...)
		if e != nil {
			return fmt.Errorf("计算下载清单失败：%w", e)
		}
		p.archives = plannedArchives(raw)
		p.lastSample = time.Now()
		p.lastBytes, job.Total = p.archives.count(m.path("/var/cache/apt/archives"))
		// A daily upgrade may be followed by a separate optional driver
		// installation. Only the upgrade itself may consume its reserve.
		optional := !slices.Equal(action, upgrade) && !(job.Kind == "package-apply" && job.Plan.Selection.Upgrade)
		unpacked, err := m.unpackedSize(ctx, list)
		if err != nil {
			return err
		}
		if err = m.checkRoom(int64(job.Total)-int64(p.lastBytes), unpacked, optional); err != nil {
			return err
		}
		if e = m.phase(job, "download", fmt.Sprintf("下载并校验安装文件 · %d 个软件包", len(list))); e != nil {
			return e
		}
		if _, e = m.apt(ctx, append([]string{"--download-only", "--assume-yes"}, action...)...); e != nil {
			return fmt.Errorf("下载安装文件失败：%w", e)
		}
		if e = m.phase(job, "verify", "复核下载后的安装计划"); e != nil {
			return e
		}
		current, e := m.plan(ctx, action)
		if e != nil {
			return e
		}
		if !slices.Equal(list, current) {
			return errChangedPlan
		}
		if e = m.checkStorageUpgrade(current); e != nil {
			return e
		}
		if e = m.checkRoom(0, unpacked, optional); e != nil {
			return e
		}
		if e = m.phase(job, "install", fmt.Sprintf("正在解包和配置 · %d 个软件包", len(list))); e != nil {
			return e
		}
		records, e := m.beginInstall(ctx, job, action, list)
		if e != nil {
			return fmt.Errorf("无法登记软件包来源，未进行安装。%w", e)
		}
		_, installErr := m.apt(ctx, append([]string{"-y", "--no-download"}, action...)...)
		auditErr := m.finishInstall(context.WithoutCancel(ctx), records, list)
		if installErr != nil || auditErr != nil {
			return fmt.Errorf("安装或结果核对失败，部分软件可能已更新。请查阅 APT 与 dpkg 日志。%w", errors.Join(installErr, auditErr))
		}
		job.Changed += len(list)
		for _, pkg := range list {
			if rebootPackage(pkg.Name) {
				job.Reboot = true
			}
		}
		if err := m.activateZFS(ctx, job); err != nil {
			return err
		}
	}
	if err := m.phase(job, "finish", "检查剩余更新与重启要求"); err != nil {
		return err
	}
	list, e := m.plan(ctx, upgrade)
	if e != nil {
		return e
	}
	job.Checked = time.Now().UTC()
	var snapshot []string
	for _, change := range list {
		snapshot = append(snapshot, change.Name+"="+change.To)
	}
	slices.Sort(snapshot)
	job.Snapshot = secure.Digest(strings.Join(snapshot, "\n"))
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
	if j, e := m.programState(ctx); e != nil || j.busy() {
		return errors.New("程序更新尚未完成，请稍后重试")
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
	job := Report{Progress: Progress{ID: secure.Random(16)}, Kind: kind, Started: now, BootID: bootID()}
	if kind == "daily" {
		if cfg.Mode == "off" {
			return nil
		}
		if prev.Status == "queued" || prev.Status == "running" {
			prev, e = m.readReport(ctx, true)
			if e != nil {
				return e
			}
			if prev.Status == "queued" || prev.Status == "running" {
				return nil
			}
		}
		if !m.scheduleMatches(cfg.Schedule) {
			return errors.New("当前时间不在计划内，已暂停操作系统计划更新")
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
		job.Operation, job.Targets = prev.Operation, prev.Targets
		if prev.ID != "" {
			job.ID = prev.ID
		}
	} else {
		return os.ErrPermission
	}
	job.inherit(prev)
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
	if job.Operation == "remove" && job.Kind == "package-apply" {
		job.Message = fmt.Sprintf("已卸载 %d 个软件包，保留配置。请重新检查系统更新。", job.Changed)
	} else if job.Kind == "check" || job.Kind == "daily" && cfg.Mode == "notify" {
		job.Message = fmt.Sprintf("检查完成，有 %d 个软件包可更新", job.Count)
	}
	if job.zfsNote != "" {
		job.Message += "。" + job.zfsNote
	}
	if job.Kind == "package-plan" && e == nil {
		if job.Plan == nil {
			job.Message = "所选软件包已是最新版本，无需安装"
		} else {
			job.Message = fmt.Sprintf("预计变更 %d 个软件包。请在 10 分钟内确认计划。", len(job.Plan.Changes))
		}
	}
	if job.Kind == "package-apply" || e != nil {
		job.Plan = nil
	}
	if e != nil {
		job.Message = e.Error()
		job.Status = "error"
	}
	if errors.Is(e, errStopped) {
		job.Status = "stopped"
		job.Message = errStopped.Error()
		if job.Phase == "remove" || job.Phase == "install" || job.Phase == "finish" {
			job.Message += "，部分变更可能已完成，请重新检查软件包状态"
		}
		e = nil
	}
	job.Stopping = false
	job.Worker = ""
	job.Latest = finish
	job.Rate = 0
	job.add(job.Message)
	if saveErr := m.report(job); saveErr != nil {
		return saveErr
	}
	if historyErr := m.archiveReport(job); historyErr != nil && e == nil {
		return historyErr
	}
	return e
}
