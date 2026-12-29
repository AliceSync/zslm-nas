package appliance

import (
	"errors"
	"time"

	"github.com/AliceSync/go-nas/internal/secure"
	"github.com/AliceSync/go-nas/internal/version"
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
		if req.Settings.Network.User != "" {
			return Status{}, errors.New("演示环境不接收代理凭据")
		}
		next, err := req.Settings.Normalized()
		if err != nil {
			return Status{}, err
		}
		d.trial = &networkTrial{ID: secure.Random(16), Old: *d.prefs, Until: time.Now().Unix() + 120}
		d.prefs = &next
	case "packages":
		return Status{Managed: true, Inventory: &Inventory{Kernel: "6.12 · 演示", Baseline: true, Items: []InstalledPackage{{"go-nas", version.Number, version.Number}, {"linux-image-amd64", "6.12.122-1", "6.12.117-1"}, {"smartmontools", "7.4", ""}}}}, nil
	case "settings":
		next, e := req.Settings.Normalized()
		if e != nil {
			return Status{}, e
		}
		d.prefs = &next
	case "check", "upgrade", "driver":
		if req.Action == "driver" {
			if e := validDrivers([]string{req.Driver}); e != nil {
				return Status{}, e
			}
		}
		now := time.Now().UTC()
		d.report = Report{Kind: req.Action, Started: now, Finished: &now, Status: "ok", Message: "演示任务完成，未联系软件源或修改主机"}
		if req.Action == "check" {
			d.report.Pending = []Package{{Name: "linux-image-amd64", From: "演示", To: "示例补丁"}, {Name: "openssh-server", From: "演示", To: "示例补丁"}}
			d.report.Count = 2
		}
	case "activate":
		key, e := Credentials(req.Secret, req.Key)
		if e != nil {
			return Status{}, e
		}
		d.accounts[req.User] = identity{Name: Login(req.User), Enabled: true, Key: key}
	case "revoke":
		delete(d.accounts, req.User)
	case "proxy", "whoami", "status", "monitor":
	default:
		return Status{}, errors.New("演示不支持此操作")
	}
	out := Status{Managed: true, Enrolled: true, SSH: Login(req.User), Activated: d.accounts[req.User].Enabled, PublicKey: d.accounts[req.User].Key, Settings: *d.prefs, Report: d.report, TrustedSources: true, RootLocked: true, Timer: "active"}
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
