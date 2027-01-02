package appliance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const dpkg = "/usr/bin/dpkg"
const packageFlags = `-f=${binary:Package}\t${db:Status-Status}\t${Version}\t${db:Status-Want}\t${Essential}\t${Protected}\t${Priority}\tEND\n`

func removalFlags(raw string, changes []Package) error {
	expected := make(map[string]string, len(changes))
	for _, v := range changes {
		expected[v.Name] = v.From
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 8 || f[7] != "END" {
			return errInventory
		}
		name := nativeName(f[0])
		if expected[name] == "" || expected[name] != f[2] || f[1] != "installed" {
			return errChangedPlan
		}
		if f[3] != "install" || f[4] != "" && f[4] != "no" || f[5] != "" && f[5] != "no" || !slices.Contains([]string{"optional", "extra", "standard"}, f[6]) {
			return fmt.Errorf("%s 已锁定、受系统保护或状态异常，不能卸载", name)
		}
		delete(expected, name)
	}
	if len(expected) > 0 {
		return errChangedPlan
	}
	return nil
}

func (m *Engine) removable(ctx context.Context, s Selection) ([]Package, error) {
	if !s.Remove || !s.valid() {
		return nil, errSelected
	}
	inv, err := m.inventory(ctx)
	if err != nil {
		return nil, err
	}
	changes := make([]Package, 0, len(s.Names))
	for _, n := range s.Names {
		r, ok := inv.Managed[n]
		if !ok {
			r, ok = inv.Managed[n+":amd64"]
		}
		if !ok {
			return nil, fmt.Errorf("%s 没有本系统的安装记录，不能卸载", n)
		}
		if r.Protected != "" {
			return nil, fmt.Errorf("无法卸载 %s。%s", n, r.Protected)
		}
		changes = append(changes, Package{Name: n, From: r.Version})
	}
	raw, e := m.quick(ctx, "/usr/bin/dpkg-query", append([]string{"-W", packageFlags}, s.Names...)...)
	if e != nil {
		return nil, e
	}
	if e = removalFlags(raw, changes); e != nil {
		return nil, e
	}
	if e = m.guardFeatures(ctx, s.Names); e != nil {
		return nil, e
	}
	return changes, nil
}

func (m *Engine) removePackages(ctx context.Context, job *Report) error {
	p := job.Plan
	job.Route = "本机 · 不联网"
	if !p.Selection.valid() || !p.Selection.Remove {
		return errSelected
	}
	if e := m.phase(job, "plan", "核对安装记录、在用功能和反向依赖"); e != nil {
		return e
	}
	lock, e := LockPackageUse(m.Dir, true)
	if e != nil {
		return e
	}
	defer lock.Close()
	allocation, e := LockAllocation(m.Dir)
	if e != nil {
		return e
	}
	defer allocation.Close()
	changes, e := m.removable(ctx, p.Selection)
	if e != nil {
		return e
	}
	// dpkg operates only on these exact package names. APT must never
	// resolve a request by removing additional packages or auto-removing
	// dependencies. Keep config files, and run the dry run again on apply.
	args := append([]string{"--refuse-depends,depends-version,hold,remove-reinstreq,remove-essential,remove-protected", "--remove"}, p.Selection.Names...)
	if _, e = m.run(ctx, 2*time.Minute, nil, dpkg, append([]string{"--no-act"}, args...)...); e != nil {
		return fmt.Errorf("卸载模拟失败，请检查其他软件的依赖关系与 dpkg 状态。%w", e)
	}
	if job.Kind == "package-plan" {
		p.reviewed(changes, time.Now().UTC())
		return nil
	}
	if job.Kind != "package-apply" || !time.Now().Before(p.Until) || !slices.Equal(p.Changes, changes) {
		return errChangedPlan
	}
	records, e := m.managedPackages()
	if e != nil {
		return e
	}
	job.Packages = len(changes)
	if e = m.phase(job, "remove", fmt.Sprintf("仅卸载已确认的 %d 个软件包，保留配置", len(changes))); e != nil {
		return e
	}
	_, runErr := m.run(ctx, 2*time.Hour, nil, dpkg, args...)
	// A failing maintainer script may have removed a subset of a batch.
	// Reconcile against the actual installation even if a stop was requested.
	live, e := m.installedPackages(context.WithoutCancel(ctx))
	if e != nil {
		return errors.Join(runErr, e)
	}
	for _, v := range changes {
		if liveVersion(live, v.Name) != "" {
			continue
		}
		delete(records, v.Name)
		job.Changed++
		if rebootPackage(v.Name) {
			job.Reboot = true
		}
	}
	if err := secure.Save(m.file(packageFile), records); err != nil {
		return errors.Join(runErr, err)
	}
	if runErr != nil {
		return fmt.Errorf("已卸载 %d 项，请核对 dpkg 日志。%w", job.Changed, runErr)
	}
	if job.Changed != len(changes) {
		return errors.New("部分软件包仍在系统内，请重新核对清单")
	}
	return nil
}
