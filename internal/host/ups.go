package host

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/ups"
)

type UPSStatus struct {
	Policy  ups.Policy       `json:"policy"`
	Token   string           `json:"token"`
	Driver  bool             `json:"driver"`
	Devices []USBPowerDevice `json:"devices,omitempty"`
	Checked *time.Time       `json:"checked,omitempty"`
	Since   *time.Time       `json:"since,omitempty"`
	Reading *ups.Reading     `json:"reading,omitempty"`
	Warning string           `json:"warning,omitempty"`
	Pending string           `json:"pending,omitempty"`
}
type upsMonitor struct {
	mu          sync.Mutex
	status      atomic.Pointer[UPSStatus]
	sequence    ups.Sequence
	lastAttempt time.Time
	stopping    bool
}

func newUPS(p ups.Policy) *UPSStatus { return &UPSStatus{Policy: p, Token: revisionOf(p)} }
func (m *Machine) upsFile() string   { return filepath.Join(m.db, "ups.json") }
func (m *Machine) upsInfo(devices bool) *UPSStatus {
	status := m.ups.status.Load()
	if status == nil {
		return nil
	}
	out := *status
	if devices {
		out.Driver = available(upsDriver)
		if out.Driver {
			out.Devices = powerDevices()
		}
	} else {
		out.Policy = ups.Policy{Mode: status.Policy.Mode, Shutdown: status.Policy.Shutdown}
		out.Token = ""
	}
	if out.Reading != nil && (out.Checked == nil || time.Since(*out.Checked) > 3*ups.Period) {
		out.Warning = "UPS 状态已过期，自动关机暂停"
		out.Reading = nil
	}
	return &out
}

// A policy cannot arm shutdown and change the source in one request.
// Recheck mains power before arming, independently of the UI snapshot.
func verifiedPolicy(r Request, prior *UPSStatus) error {
	if r.Action != "save" || r.UPS == nil || prior == nil || r.Token != prior.Token {
		return errPlan
	}
	if err := r.UPS.Validate(); err != nil {
		return err
	}
	if r.UPS.Shutdown {
		if r.Confirm != "UPS-SHUTDOWN" || prior.Policy.Source() != r.UPS.Source() {
			return errors.New("请先仅监测同一 UPS，核对状态后再开启自动关机")
		}
		if prior.Warning != "" || prior.Reading == nil || prior.Reading.Battery || prior.Reading.Inhibit || prior.Reading.Low || prior.Checked == nil || time.Since(*prior.Checked) > 3*ups.Period {
			return errors.New("请在 UPS 市电正常且监测数据有效时开启自动关机")
		}
	}
	return nil
}

func (m *Machine) changeUPS(ctx context.Context, r Request) (Reply, error) {
	if !appliance.Enabled() {
		return Reply{}, os.ErrPermission
	}
	if r.Action == "" {
		info := m.upsInfo(true)
		if info == nil {
			return Reply{}, errors.New("UPS 服务正在初始化，请稍后刷新")
		}
		return Reply{UPS: info}, nil
	}
	u := &m.ups
	if !u.mu.TryLock() {
		return Reply{}, errors.New("UPS 采样或设置正在进行，请稍后重试")
	}
	defer u.mu.Unlock()
	old := u.status.Load()
	if e := verifiedPolicy(r, old); e != nil {
		return Reply{}, e
	}
	if u.stopping {
		return Reply{}, errors.New("系统正在关机")
	}
	p := *r.UPS
	next := newUPS(p)
	changeDriver := p.Source() != old.Policy.Source() && (p.Mode == "usb" || old.Policy.Mode == "usb") || p.Mode == "usb" && old.Warning != ""
	if p.Mode == "usb" && !poweredBy(p.USB) {
		return Reply{}, errors.New("请检查 USB UPS 是否唯一且由 Debian NUT 支持")
	}
	if p.Mode == "network" || p.Shutdown {
		reading, e := readPower(ctx, p)
		if e != nil {
			return Reply{}, e
		}
		if p.Shutdown && (reading.Battery || reading.Inhibit || reading.Low) {
			return Reply{}, errors.New("UPS 状态已变化，请在市电正常后重试")
		}
		now := time.Now()
		next.Checked, next.Reading = &now, &reading
	} else if p.Mode == "usb" && !changeDriver {
		next.Checked, next.Reading = old.Checked, old.Reading
	}
	if changeDriver {
		if e := m.setDriver(p); e != nil {
			return Reply{}, errors.Join(e, m.setDriver(old.Policy))
		}
	}
	if e := secure.Save(m.upsFile(), p); e != nil {
		if changeDriver {
			e = errors.Join(e, m.setDriver(old.Policy))
		}
		return Reply{}, e
	}
	u.sequence = ups.Sequence{}
	u.lastAttempt = time.Time{}
	u.status.Store(next)
	log.Printf("UPS 监测方式 %s，自动关机 %t", p.Mode, p.Shutdown)
	return Reply{UPS: m.upsInfo(true)}, nil
}
func (m *Machine) loadUPS() {
	u := &m.ups
	u.mu.Lock()
	defer u.mu.Unlock()
	p := ups.Policy{Mode: "off"}
	err := secure.LoadBounded(m.upsFile(), &p, 16384)
	if os.IsNotExist(err) {
		err = nil
	}
	if err == nil {
		err = p.Validate()
	}
	if err != nil {
		s := newUPS(ups.Policy{Mode: "off"})
		s.Warning = "UPS 配置无法验证，已停用。请检查代理日志或重新保存配置"
		log.Printf("%s，%v", s.Warning, err)
		u.status.Store(s)
		return
	}
	s := newUPS(p)
	if p.Mode == "usb" {
		if err = m.setDriver(p); err != nil {
			s.Warning = "USB UPS 驱动启动失败，请检查驱动日志"
			log.Printf("%s，%v", s.Warning, err)
		}
	}
	u.status.Store(s)
}
func (m *Machine) watchUPS(ctx context.Context) {
	if !appliance.Enabled() {
		return
	}
	m.loadUPS()
	for ctx.Err() == nil {
		m.sampleUPS(ctx, readPower, m.upsPower)
		select {
		case <-ctx.Done():
			return
		case <-time.After(ups.Period):
		}
	}
}

type readUPS func(context.Context, ups.Policy) (ups.Reading, error)

func upsChanged(old, next *UPSStatus) bool {
	if old.Warning != next.Warning || old.Pending != next.Pending {
		return true
	}
	if old.Reading == nil || next.Reading == nil {
		return old.Reading != next.Reading
	}
	return old.Reading.Status != next.Reading.Status
}
func (m *Machine) sampleUPS(ctx context.Context, read readUPS, power func(context.Context, ups.Policy) error) {
	u := &m.ups
	u.mu.Lock()
	defer u.mu.Unlock()
	old := u.status.Load()
	if old == nil || old.Policy.Mode == "off" || u.stopping {
		return
	}
	next := newUPS(old.Policy)
	sample, e := read(ctx, old.Policy)
	now := time.Now()
	next.Checked = &now
	if e != nil {
		next.Warning = e.Error()
	} else {
		next.Reading = &sample
	}
	reason := u.sequence.Observe(now, old.Policy, next.Reading)
	if !u.sequence.Since.IsZero() {
		since := u.sequence.Since
		next.Since = &since
	}
	if reason != "" && ctx.Err() == nil {
		next.Pending = reason
		if u.lastAttempt.IsZero() || now.Sub(u.lastAttempt) >= 25*time.Second {
			u.lastAttempt = now
			run, cancel := context.WithTimeout(ctx, 12*time.Second)
			if e = power(run, next.Policy); e != nil {
				next.Warning = "自动关机暂缓，将复核供电后重试。" + e.Error()
			} else {
				u.stopping = true
			}
			cancel()
		} else {
			next.Warning = old.Warning
		}
	} else {
		u.lastAttempt = time.Time{}
	}
	if upsChanged(old, next) {
		if next.Reading == nil {
			log.Printf("UPS 监测中断，%s", next.Warning)
		} else {
			log.Printf("UPS %s %s %s", sample.Status, next.Pending, next.Warning)
		}
	}
	u.status.Store(next)
}

// Ask only verified, managed guests to shut down through their ACPI path.
// Never destroy, force halt, or change a foreign domain. The appliance's
// normal power transaction remains the final arbiter.
func (m *Machine) upsPower(ctx context.Context, p ups.Policy) error {
	if m.appliance == nil {
		return os.ErrPermission
	}
	if e := m.storageOps.enter(ctx); e != nil {
		return e
	}
	defer m.storageOps.leave()
	if !m.vmMu.TryLock() {
		return errors.New("虚拟机操作正在进行")
	}
	defer m.vmMu.Unlock()
	running := ""
	if available(virsh) {
		var err error
		running, err = m.virsh(ctx, "list", "--name")
		if err != nil {
			return errors.New("无法核对运行中的虚拟机")
		}
		for _, name := range strings.Fields(running) {
			alias, ok := strings.CutPrefix(name, "zslmnas-")
			if !ok {
				continue
			}
			if v, e := m.knownVM(ctx, alias); e == nil {
				if _, e = m.virsh(ctx, "shutdown", v.UUID); e != nil {
					log.Printf("UPS 请求关闭虚拟机 %s 未完成", alias)
				}
			}
		}
	}
	if running != "" {
		return errors.New("正在等待虚拟机正常关闭")
	}
	if err := powerReady(readArrays(), ""); err != nil {
		return err
	}
	check, e := readPower(ctx, p)
	if e != nil || !check.Battery || check.Inhibit {
		return errors.New("供电状态可能已恢复或无法确认")
	}
	since := m.ups.sequence.Since
	delay := p.Delay > 0 && !since.IsZero() && time.Since(since) >= time.Duration(p.Delay)*time.Second
	low := check.Low || p.Charge > 0 && check.Charge != nil && *check.Charge <= float64(p.Charge)
	if !delay && !low {
		return errors.New("电量已恢复")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	log.Print("UPS 掉电条件已复核，申请系统正常关机")
	return m.appliance.Power(ctx, "poweroff")
}

func (d *Demo) demoUPS(r Request) (Reply, error) {
	if d.ups == nil {
		d.ups = newUPS(ups.Policy{Mode: "off"})
	}
	if r.Action != "" {
		if e := verifiedPolicy(r, d.ups); e != nil {
			return Reply{}, e
		}
		if r.UPS.Mode == "usb" && r.UPS.USB != "0764:0501" {
			return Reply{}, os.ErrInvalid
		}
		d.ups = newUPS(*r.UPS)
	}
	out := *d.ups
	out.Driver = true
	out.Devices = []USBPowerDevice{{ID: "0764:0501", Label: "演示备用电源"}}
	if out.Policy.Mode != "off" {
		now := time.Now()
		charge, load, runtime := 98.0, 17.0, 2230.0
		out.Checked = &now
		out.Reading = &ups.Reading{Status: "OL", Model: "演示备用电源", Charge: &charge, Runtime: &runtime, Load: &load}
		d.ups = &out
	}
	return Reply{UPS: &out}, nil
}
