package appliance

import (
	"errors"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/version"
)

type Demo struct {
	trial    *networkTrial
	prefs    *Settings
	report   Report
	accounts map[string]identity
}

func (d *Demo) Do(req Request) (Status, error) {
	if d.prefs == nil {
		cfg := Default()
		d.prefs = &cfg
		d.accounts = map[string]identity{"alice": {Name: Login("alice"), Enabled: true}}
	}
	if d.trial != nil && time.Now().Unix() >= d.trial.Until {
		d.prefs = &d.trial.Old
		d.trial = nil
	}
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
		history := []Report{}
		if d.report.Status != "" {
			r := d.report
			r.Plan = nil
			history = append(history, r)
		}
		return Status{Managed: true, History: history}, nil
	case "packages":
		return Status{Managed: true, Inventory: &Inventory{Kernel: "6.12 · 演示", Baseline: true, Items: []InstalledPackage{{"zslm-nas", version.Number, version.Number}, {"linux-image-amd64", "6.12.122-1", "6.12.117-1"}, {"smartmontools", "7.4", ""}}}}, nil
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
			from := ""
			if p.Selection.Upgrade {
				from = "演示旧版"
			}
			changes = append(changes, Package{Name: name, From: from, To: "演示新版"})
		}
		p.reviewed(changes, now)
		d.report = Report{Progress: Progress{ID: secure.Random(16)}, Status: "ok", Kind: req.Action, Plan: p, Started: now, Finished: &now, BootID: bootID(), Message: "演示预览，未联系软件源。请核对计划。"}
	case "package-apply":
		now := time.Now().UTC()
		p, err := d.report.applyPlan(req, now)
		if err != nil {
			return Status{}, err
		}
		d.report = Report{Progress: Progress{ID: secure.Random(16)}, Status: "ok", Kind: req.Action, Changed: len(p.Changes), Started: now, Finished: &now, Message: "已完成演示安装，未修改主机"}
	case "check", "upgrade", "driver":
		if req.Action == "driver" {
			if e := validDrivers([]string{req.Driver}); e != nil {
				return Status{}, e
			}
		}
		now := time.Now().UTC()
		d.report = Report{Progress: Progress{ID: secure.Random(16)}, Kind: req.Action, Started: now, Finished: &now, Status: "ok", Message: "演示任务完成，未联系软件源或修改主机"}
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
	out := Status{Clock: time.Now().Format("Mon 15:04 MST (UTC-07:00)"), Managed: true, Enrolled: true, SSH: Login(req.User), Activated: d.accounts[req.User].Enabled, PublicKey: d.accounts[req.User].Key, Settings: *d.prefs, Report: d.report, TrustedSources: true, RootLocked: true, Timer: "active"}
	if d.trial != nil {
		out.TrialID = d.trial.ID
		out.TrialUntil = d.trial.Until
	}
	for i, p := range drivers {
		v := ""
		if i == 0 {
			v = "6.12 · 演示"
		}
		out.Drivers = append(out.Drivers, Driver{p.pkg, p.title, i == 0 || i == 1 || i == 3, v})
	}
	return out, nil
}
