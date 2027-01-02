// Package appliance implements the root-only subset of ZSLM NAS that manages a
// dedicated Debian installation. Handlers are reachable only on the local
// agent socket after peer verification, never directly via a TCP listener.
package appliance

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const Root = "/var/lib/zslm-nas-agent"
const Marker = "/etc/zslm-nas/appliance"
const source = "/etc/apt/sources.list.d/zslm-nas.sources"

func Enabled() bool {
	st, e := os.Lstat(Marker)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return false
	}
	v, e := os.ReadFile(Marker)
	return e == nil && string(v) == "debian-13-v1\n"
}

type Settings struct {
	Schedule Schedule       `json:"schedule"`
	Network  netcfg.Profile `json:"network,omitempty"`
	Mode     string         `json:"mode"`
	Proxy    string         `json:"proxy"`
	Drivers  []string       `json:"drivers"`
}

func Default() Settings {
	return Settings{Schedule: defaultSchedule(), Mode: "auto", Drivers: []string{}}
}
func (s Settings) Normalized() (Settings, error) {
	if s.Mode != "auto" && s.Mode != "notify" && s.Mode != "off" {
		return s, errors.New("未知更新策略")
	}
	var err error
	if s.Schedule, err = s.Schedule.normalized(); err != nil {
		return s, err
	}
	if s.Proxy, err = netcfg.Proxy(s.Proxy); err != nil {
		return s, err
	}
	if s.Network.Proxy != "" && s.Network.Proxy != s.Proxy {
		return s, errors.New("请只填写一处系统代理")
	}
	profile, err := s.NetworkProfile().Normalized()
	if err != nil {
		return s, err
	}
	profile.Proxy = ""
	s.Network = profile
	if err = validDrivers(s.Drivers); err != nil {
		return s, err
	}
	return s, nil
}
func (s Settings) NetworkProfile() netcfg.Profile {
	p := s.Network
	p.Proxy = s.Proxy
	return p
}

type Request struct {
	JobID     string    `json:"jobId,omitempty"`
	Selection Selection `json:"selection"`
	PlanID    string    `json:"planId,omitempty"`
	Owner     string    `json:"owner,omitempty"`
	TrialID   string    `json:"trialId,omitempty"`
	Action    string    `json:"action"`
	User      string    `json:"user,omitempty"`
	Secret    string    `json:"secret,omitempty"`
	Key       string    `json:"key,omitempty"`
	Settings  Settings  `json:"settings"`
	Driver    string    `json:"driver,omitempty"`
}
type Status struct {
	BootID          string          `json:"bootId,omitempty"`
	History         []Report        `json:"history,omitempty"`
	Clock           string          `json:"clock,omitempty"`
	TrialID         string          `json:"trialId,omitempty"`
	TrialUntil      int64           `json:"trialUntil,omitempty"`
	RoutePasswords  map[string]bool `json:"routePasswords,omitempty"`
	HasPassword     bool            `json:"hasPassword,omitempty"`
	Inventory       *Inventory      `json:"inventory,omitempty"`
	Enrolled        bool            `json:"enrolled"`
	Managed         bool            `json:"managed"`
	SSH             string          `json:"ssh"`
	Activated       bool            `json:"activated"`
	PublicKey       string          `json:"publicKey,omitempty"`
	HostFingerprint string          `json:"hostFingerprint,omitempty"`
	Settings        Settings        `json:"settings"`
	Report          Report          `json:"report"`
	Drivers         []Driver        `json:"drivers"`
	Reboot          bool            `json:"reboot"`
	TrustedSources  bool            `json:"trustedSources"`
	RootLocked      bool            `json:"rootLocked"`
	Timer           string          `json:"timer"`
}
type Engine struct {
	Dir  string
	mu   sync.Mutex
	run  Runner
	root string // filesystem root for isolated tests
}

func New() *Engine                        { return &Engine{Dir: Root, run: execute, root: "/"} }
func (m *Engine) path(name string) string { return filepath.Join(m.root, name) }
func (m *Engine) file(name string) string { return filepath.Join(m.Dir, name) }

type Runner func(context.Context, time.Duration, io.Reader, string, ...string) (string, error)
type sink struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (b *sink) Write(p []byte) (int, error) {
	n := len(p)
	if n > b.limit {
		b.over = true
		p = p[:b.limit]
	}
	b.limit -= len(p)
	b.buf.Write(p)
	return n, nil
}
func execute(ctx context.Context, timeout time.Duration, in io.Reader, cmd string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	p, _ := ctx.Value(progressKey{}).(*aptProgress)
	var c *exec.Cmd
	if (cmd == aptGet || cmd == dpkg) && p != nil {
		c = exec.Command(cmd, args...)
	} else {
		c = exec.CommandContext(ctx, cmd, args...)
	}
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=/root", "DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_MODE=l", "SYSTEMD_PAGER="}
	c.Stdin = in
	out := &sink{limit: 8 << 20}
	se := &sink{limit: 4096}
	c.Stdout = out
	c.Stderr = se
	c.WaitDelay = 3 * time.Second
	if (cmd == aptGet || cmd == dpkg) && p != nil {
		return p.run(ctx, c, out, se)
	}
	e := c.Run()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if e != nil {
		var exit *exec.ExitError
		if cmd == getent && len(args) == 2 && errors.As(e, &exit) && exit.ExitCode() == 2 && out.buf.Len() == 0 && se.buf.Len() == 0 {
			return "", errNoEntry
		}
		// Never expose stdin, secrets, raw APT sources or command arguments.
		log.Printf("appliance command=%s failed=%v", cmd, e)
		return "", errors.New(filepath.Base(cmd) + " 执行失败，请检查主机服务、锁和系统日志")
	}
	if out.over && !(cmd == aptGet && !contains(args, "-s")) {
		return "", errors.New("系统命令输出过大")
	}
	return strings.TrimSpace(out.buf.String()), nil
}
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
func (m *Engine) quick(ctx context.Context, cmd string, args ...string) (string, error) {
	return m.run(ctx, 25*time.Second, nil, cmd, args...)
}
func (m *Engine) settings() (Settings, error) {
	v := Default()
	if err := secure.Load(m.file("system.json"), &v); err != nil && !errors.Is(err, os.ErrNotExist) {
		return v, err
	}
	return v.Normalized()
}
func (m *Engine) Do(ctx context.Context, r Request) (Status, error) {
	if !Enabled() {
		return Status{}, errors.New("请使用系统安装脚本启用专用主机管理")
	}
	if r.Action != "monitor" && !model.Name(r.User) || r.User == "root" && r.Action == "activate" {
		return Status{}, os.ErrPermission
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out Status
	out.Managed = true
	switch r.Action {
	case "check-new", "check-promotion":
		return out, m.preflight(ctx, r.User, r.Action == "check-promotion")
	case "stop-maintenance":
		report, e := m.stopJob(ctx, r.JobID)
		out.Report = report
		return out, e
	case "progress":
		report, e := m.currentReport(ctx)
		out.Report = report
		return out, e
	case "history":
		history, e := m.reports()
		out.History = history
		return out, e
	case "packages":
		list, e := m.inventory(ctx)
		out.Inventory = list
		return out, e
	case "monitor":
		return m.systemHealth(ctx, out)
	case "network-keep", "network-restore":
		if err := m.finishTrial(r.TrialID, r.Action == "network-keep"); err != nil {
			return out, err
		}
	case "network":
		if err := m.configure(r.Settings, true); err != nil {
			return out, err
		}
	case "settings":
		old, e := m.settings()
		if e != nil {
			return out, e
		}
		// Update and driver controls cannot silently replace egress policy.
		old.Mode = r.Settings.Mode
		old.Schedule = r.Settings.Schedule
		old.Drivers = r.Settings.Drivers
		if err := m.changeSettings(old); err != nil {
			return out, err
		}
	case "activate", "sync", "revoke", "suspend", "public-key", "console-key":
		// Once started, finish closing or activating the credential even if
		// the browser disconnects. Each individual operation has a deadline.
		if err := m.identity(context.Background(), r); err != nil {
			return out, err
		}
		if r.Action == "revoke" || r.Action == "suspend" || r.Action == "console-key" {
			return out, nil
		}
	case "check", "upgrade", "driver", "package-plan", "package-apply":
		if e := m.enqueue(r); e != nil {
			return out, e
		}
	case "status", "whoami", "proxy":
	default:
		return out, errors.New("不支持的主机配置")
	}
	if r.Action == "proxy" {
		if trial, e := m.pending(); e != nil {
			return out, e
		} else if trial != nil {
			out.TrialID = trial.ID
			out.TrialUntil = trial.Until
		}
		s, e := m.settings()
		out.Settings = s
		return out, e
	}
	who, e := m.lookup(r.User)
	if e != nil {
		return out, e
	}
	out.SSH = Login(r.User)
	out.Activated = who.Enabled
	out.PublicKey = who.Key
	if r.Action == "whoami" || r.Action == "sync" {
		return out, nil
	}
	if trial, e := m.pending(); e != nil {
		return out, e
	} else if trial != nil {
		out.TrialID = trial.ID
		out.TrialUntil = trial.Until
	}
	out.HostFingerprint = m.hostFingerprint()
	out.Drivers = m.detect(ctx)
	return m.systemHealth(ctx, out)
}

// Do not scan the full dpkg database or look up individual SSH accounts when
// refreshing dashboard alerts. Executed outside the browser request path.
func (m *Engine) systemHealth(ctx context.Context, out Status) (Status, error) {
	var e error
	if _, e = os.Stat(m.file("enrolled")); e == nil {
		out.Enrolled = true
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if out.Settings, e = m.settings(); e != nil {
		return out, e
	}
	if out.Report, e = m.currentReport(ctx); e != nil {
		return out, e
	}
	out.BootID = bootID()
	out.TrustedSources = m.trusted()
	out.Clock = time.Now().Format("Mon 15:04 MST (UTC-07:00)")
	out.Timer, _ = m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", timerUnit)
	if !m.scheduleMatches(out.Settings.Schedule) {
		out.Timer = "changed"
	}
	out.RootLocked = m.locked(ctx)
	if _, err := os.Stat(m.path("/run/reboot-required")); err == nil {
		out.Reboot = true
	}
	out.Reboot = out.Reboot || out.Report.Reboot && out.Report.BootID == bootID()
	return out, nil
}
