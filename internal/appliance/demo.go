package appliance

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/version"
)

type Demo struct {
	installed map[string]string
	managed   managedPackages
	history   []Report
	trial     *networkTrial
	prefs     *Settings
	report    Report
	accounts  map[string]identity
}

func (d *Demo) Do(req Request) (Status, error) {
	if d.prefs == nil {
		cfg := Default()
		d.installed = map[string]string{"zslm-nas": version.Number, "openssh-server": "10.0p1-demo", "linux-image-amd64": "6.12.122-1", "smartmontools": "7.4"}
		d.managed = managedPackages{"smartmontools": {Installed: time.Now().UTC(), Version: "7.4", Origin: "direct", Protected: "系统运行所需"}}
		d.prefs = &cfg
		d.accounts = map[string]identity{"alice": {Name: Login("alice"), Enabled: true}}
	}
	if d.trial != nil && time.Now().Unix() >= d.trial.Until {
		d.prefs = &d.trial.Old
		d.trial = nil
	}
	prior := d.report
	switch req.Action {
	case "network-keep", "network-restore":
		if d.trial == nil || d.trial.ID != req.TrialID {
			return Status{}, errors.New("未找到试用设置")
		}
		if req.Action == "network-restore" {
			d.prefs = &d.trial.Old
		}
		d.trial = nil
	case "network":
		if d.trial != nil {
			return Status{}, errors.New("请先确认网络设置")
		}
		if req.Settings.Network.HasCredentials() {
			return Status{}, errors.New("演示环境不接收代理凭据")
		}
		req.Settings.Mode = d.prefs.Mode
		req.Settings.Drivers = d.prefs.Drivers
		req.Settings.Schedule = d.prefs.Schedule
		next, err := req.Settings.Normalized()
		if err != nil {
			return Status{}, err
		}
		d.trial = &networkTrial{ID: secure.Random(16), Old: *d.prefs, Until: time.Now().Unix() + 120}
		d.prefs = &next
	case "check-new", "check-promotion":
		return Status{Managed: true}, CheckName(req.User)
	case "progress":
		return Status{Managed: true, Report: d.report}, nil
	case "history":
		return Status{Managed: true, History: slices.Clone(d.history)}, nil
	case "packages":
		inv := &Inventory{Kernel: "6.12 · 演示", Baseline: true, Managed: maps.Clone(d.managed)}
		initial := map[string]string{"zslm-nas": version.Number, "openssh-server": "10.0p1-demo", "linux-image-amd64": "6.12.117-1"}
		for _, n := range slices.Sorted(maps.Keys(d.installed)) {
			inv.Items = append(inv.Items, InstalledPackage{n, d.installed[n], initial[n]})
		}
		return Status{Managed: true, Inventory: inv}, nil
	case "settings":
		cfg := *d.prefs
		cfg.Mode = req.Settings.Mode
		cfg.Drivers = req.Settings.Drivers
		cfg.Schedule = req.Settings.Schedule
		next, e := cfg.Normalized()
		if e != nil {
			return Status{}, e
		}
		d.prefs = &next
	case "package-plan":
		p, e := newPackagePlan(req)
		if e != nil {
			return Status{}, e
		}
		now := time.Now().UTC()
		changes := make([]Package, 0, len(p.Selection.Names))
		for _, name := range p.Selection.Names {
			from := d.installed[name]
			to := "1.0-demo"
			if p.Selection.Remove {
				if r, ok := d.managed[name]; !ok || r.Protected != "" {
					return Status{}, errors.New("当前软件包不可卸载")
				}
				to = ""
			} else if p.Selection.Upgrade || from != "" {
				if from == "" {
					return Status{}, errors.New("所选更新包含尚未安装的软件包")
				}
				to = "2.0-demo"
			}
			changes = append(changes, Package{Name: name, From: from, To: to})
		}
		p.reviewed(changes, now)
		d.report = Report{Progress: Progress{ID: secure.Random(16)}, Status: "ok", Kind: req.Action, Plan: p, Started: now, Finished: &now, BootID: bootID(), Message: "演示预览，未联系软件源。请核对计划。"}
		d.report.Operation = "install"
		if p.Selection.Remove {
			d.report.Operation = "remove"
		} else if p.Selection.Upgrade {
			d.report.Operation = "upgrade"
		}
		d.report.Targets = slices.Clone(p.Selection.Names)
	case "package-apply":
		now := time.Now().UTC()
		p, err := d.report.applyPlan(req, now)
		if err != nil {
			return Status{}, err
		}
		d.report = Report{Progress: Progress{ID: secure.Random(16)}, Status: "ok", Kind: req.Action, Changed: len(p.Changes), Started: now, Finished: &now, Message: "已完成演示安装，未修改主机"}
		d.report.Operation, d.report.Targets = prior.Operation, prior.Targets
		for _, v := range p.Changes {
			if v.To == "" {
				delete(d.managed, v.Name)
				delete(d.installed, v.Name)
				d.report.Message = "已完成演示卸载，未修改主机"
				continue
			}
			r, ok := d.managed[v.Name]
			if v.From == "" || ok {
				if !ok {
					r = ManagedPackage{Installed: now, Origin: "direct"}
				}
				r.Version = v.To
				r.Protected = protectedPackage(v.Name, v.To, "", r, d.prefs.Drivers)
				d.managed[v.Name] = r
			}
			d.installed[v.Name] = v.To
		}
	case "check", "upgrade", "driver":
		if req.Action == "driver" {
			if e := validDrivers([]string{req.Driver}); e != nil {
				return Status{}, e
			}
		}
		now := time.Now().UTC()
		d.report = Report{Progress: Progress{ID: secure.Random(16)}, Kind: req.Action, Started: now, Finished: &now, Status: "ok", Message: "演示任务完成，未联系软件源或修改主机"}
		if req.Action == "driver" && d.installed[req.Driver] == "" {
			d.installed[req.Driver] = "1.0-demo"
			d.managed[req.Driver] = ManagedPackage{Origin: "driver", Installed: now, Version: "1.0-demo"}
		}
		d.report.Checked = now
		if req.Action == "check" {
			d.report.Pending = []Package{{Name: "linux-image-amd64", From: "演示", To: "示例补丁"}, {Name: "openssh-server", From: "演示", To: "示例补丁"}}
			d.report.Count = 2
		}
	case "public-key":
		v := d.accounts[req.User]
		k, err := validKey(req.Key)
		if err != nil {
			return Status{}, err
		}
		v.Key = k
		d.accounts[req.User] = v
	case "activate", "sync":
		if req.Action == "sync" {
			req.Key = d.accounts[req.User].Key
		}
		key, e := Credentials(req.Secret, req.Key)
		if e != nil {
			return Status{}, e
		}
		d.accounts[req.User] = identity{Name: Login(req.User), Enabled: true, Key: key}
	case "suspend":
		v := d.accounts[req.User]
		v.Enabled = false
		d.accounts[req.User] = v
	case "revoke":
		delete(d.accounts, req.User)
	case "proxy", "whoami", "status", "monitor":
	default:
		return Status{}, errors.New("演示不支持此操作")
	}
	if prior.ID != d.report.ID && d.report.ID != "" {
		d.report.BootID = bootID()
		if strings.HasPrefix(req.Action, "package-") {
			d.report.inherit(prior)
		}
		r := d.report
		r.Plan = nil
		d.history = append([]Report{r}, d.history[:min(len(d.history), 31)]...)
	}
	out := Status{Clock: time.Now().Format("Mon 15:04 MST (UTC-07:00)"), Managed: true, Enrolled: true, SSH: Login(req.User), Activated: d.accounts[req.User].Enabled, PublicKey: d.accounts[req.User].Key, Settings: *d.prefs, Report: d.report, TrustedSources: true, RootLocked: true, Timer: "active"}
	if d.trial != nil {
		out.TrialID = d.trial.ID
		out.TrialUntil = d.trial.Until
	}
	for i, p := range drivers {
		v := d.installed[p.pkg]
		if i == 0 {
			v = "6.12 · 演示"
		}
		out.Drivers = append(out.Drivers, Driver{p.pkg, p.title, i == 0 || i == 1 || i == 3, v})
	}
	return out, nil
}
