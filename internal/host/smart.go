package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Periodic SMART sampling is read-only. Do not wake standby disks by default.
type HealthPolicy struct {
	Interval    int  `json:"interval"` // hours, 0 disables scheduled SMART polling
	Temperature int  `json:"temperature"`
	Wake        bool `json:"wake"`
}
type Reading struct {
	Name          string    `json:"name"`
	Serial        string    `json:"serial"`
	WWN           string    `json:"wwn"`
	At            time.Time `json:"at"`
	State         string    `json:"state"`
	Unresolved    bool      `json:"unresolved,omitempty"`
	Detail        string    `json:"detail"`
	Temperature   *int      `json:"temperature,omitempty"`
	Hours         *int64    `json:"hours,omitempty"`
	LifeUsed      *int      `json:"lifeUsed,omitempty"`
	Reallocated   int64     `json:"reallocated"`
	Pending       int64     `json:"pending"`
	Uncorrectable int64     `json:"uncorrectable"`
	MediaErrors   int64     `json:"mediaErrors"`
}
type HealthReport struct {
	Policy   HealthPolicy `json:"policy"`
	Running  bool         `json:"running"`
	Checked  time.Time    `json:"checked,omitzero"`
	Problem  string       `json:"problem,omitempty"`
	Readings []Reading    `json:"readings,omitempty"`
	Previous []Reading    `json:"previous,omitempty"`
	// Identifiers of absent devices with a failed sample. Keep separately
	// from the bounded chart history so retention cannot clear a fault.
	Absent []Reading `json:"absent,omitempty"`
}
type healthStore struct {
	mu     sync.Mutex
	report HealthReport
	ready  bool
	scan   sync.Mutex
}

func defaultHealth() HealthPolicy { return HealthPolicy{Interval: 24, Temperature: 55} }
func (p HealthPolicy) valid() bool {
	return p.Interval >= 0 && p.Interval <= 168 && p.Temperature >= 30 && p.Temperature <= 95
}

func (m *Machine) healthPath() string { return filepath.Join(m.db, "smart.json") }
func (m *Machine) healthReport(history bool) HealthReport {
	m.health.mu.Lock()
	defer m.health.mu.Unlock()
	if !m.health.ready {
		var old HealthReport
		err := secure.Load(m.healthPath(), &old)
		if err != nil || !old.Policy.valid() {
			old = HealthReport{Policy: defaultHealth()}
			if !os.IsNotExist(err) {
				old.Problem = "健康记录无法读取，已采用默认计划"
			}
		}
		old.Running = false
		m.health.report = old
		m.health.ready = true
	}
	rep := m.health.report
	if !history {
		rep.Previous = nil
	}
	return rep
}
func (m *Machine) healthSettings(p *HealthPolicy) error {
	if !m.health.scan.TryLock() {
		return errors.New("健康扫描中，请稍后再改计划")
	}
	defer m.health.scan.Unlock()
	if p == nil || !p.valid() {
		return errors.New("健康采样周期为 0 至 168 小时，温度阈值 30 至 95 °C")
	}
	m.healthReport(false)
	m.health.mu.Lock()
	defer m.health.mu.Unlock()
	if m.health.report.Running {
		return errors.New("健康扫描中，请稍后再改计划")
	}
	rep := m.health.report
	rep.Policy = *p
	if err := secure.Save(m.healthPath(), rep); err != nil {
		return err
	}
	m.health.report = rep
	return nil
}

type smartJSON struct {
	Smartctl struct {
		Exit     int `json:"exit_status"`
		Messages []struct {
			Text string `json:"string"`
		} `json:"messages"`
	} `json:"smartctl"`
	Status struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature struct {
		Current *int `json:"current"`
	} `json:"temperature"`
	Powered struct {
		Hours *int64 `json:"hours"`
	} `json:"power_on_time"`
	ATA struct {
		Table []struct {
			ID  int `json:"id"`
			Raw struct {
				Value int64 `json:"value"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	NVMe struct {
		Critical int   `json:"critical_warning"`
		Used     *int  `json:"percentage_used"`
		Errors   int64 `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
}

func smartReading(d Disk, p HealthPolicy, raw []byte, err error, at time.Time) Reading {
	out := Reading{Name: d.Name, Serial: d.Serial, WWN: d.WWN, At: at, State: "unknown", Detail: "设备未提供可验证的 SMART 数据"}
	var v smartJSON
	var exit *exec.ExitError
	if json.Unmarshal(raw, &v) != nil || err != nil && (!errors.As(err, &exit) || exit.ExitCode() != v.Smartctl.Exit) {
		return out
	}
	if v.Smartctl.Exit&3 != 0 {
		if v.Smartctl.Exit == 2 && !p.Wake {
			for _, msg := range v.Smartctl.Messages {
				if containsStandby(msg.Text) {
					out.State = "standby"
					out.Detail = "设备休眠，本次未唤醒"
				}
			}
		}
		return out
	}
	out.Temperature = v.Temperature.Current
	out.Hours = v.Powered.Hours
	out.LifeUsed = v.NVMe.Used
	out.MediaErrors = v.NVMe.Errors
	for _, a := range v.ATA.Table {
		switch a.ID {
		case 5:
			out.Reallocated = a.Raw.Value
		case 197:
			out.Pending = a.Raw.Value
		case 198:
			out.Uncorrectable = a.Raw.Value
		}
	}
	switch {
	case v.Status.Passed != nil && !*v.Status.Passed || v.Smartctl.Exit&(8|16) != 0 || v.NVMe.Critical != 0:
		out.State = "failed"
		out.Detail = "设备报告健康故障或关键告警"
	case out.Temperature != nil && *out.Temperature >= p.Temperature:
		out.State = "warning"
		out.Detail = fmt.Sprintf("当前 %d °C，达到 %d °C 告警阈值", *out.Temperature, p.Temperature)
	case out.Reallocated > 0 || out.Pending > 0 || out.Uncorrectable > 0 || out.MediaErrors > 0 || out.LifeUsed != nil && *out.LifeUsed >= 100 || v.Smartctl.Exit&(32|64|128) != 0:
		out.State = "warning"
		out.Detail = "存在异常计数或历史错误，请查看完整报告"
	case v.Status.Passed != nil && *v.Status.Passed && v.Smartctl.Exit == 0:
		out.State = "ok"
		out.Detail = "SMART 健康状态通过"
	}
	return out
}

// A sleeping disk or an unsupported/partial response does not clear a
// previously confirmed critical failure. A fresh healthy result can do so.
// Never carry a fault over to a new drive that reused the Linux device name.
func trackFailure(r Reading, prior []Reading) Reading {
	if r.State == "ok" || r.State == "failed" {
		return r
	}
	for _, old := range prior {
		if (old.State == "failed" || old.Unresolved) && overlaps(Disk{Serial: r.Serial, WWN: r.WWN}, Disk{Serial: old.Serial, WWN: old.WWN}) {
			r.Unresolved = true
			r.Detail += "。上次严重故障未排除，请复查 SMART"
			break
		}
	}
	return r
}

// Preserve the last failure even if the disk is unplugged for several
// scans. Only the same identity may replace that record. Device paths are
// intentionally omitted so a new disk in the same bay is never implicated.
func absentFaults(previous, observed []Reading) []Reading {
	type id struct{ serial, wwn string }
	seen := make(map[id]bool)
	for _, r := range observed {
		seen[id{r.Serial, r.WWN}] = true
	}
	var missing []Reading
	for _, r := range previous {
		k := id{r.Serial, r.WWN}
		if k == (id{}) || seen[k] || r.State != "failed" && !r.Unresolved {
			continue
		}
		missing = append(missing, Reading{Serial: r.Serial, WWN: r.WWN, At: r.At, State: "absent", Unresolved: true})
		seen[k] = true
	}
	return missing
}

func containsStandby(s string) bool {
	return strings.Contains(strings.ToUpper(s), "STANDBY") || strings.Contains(strings.ToUpper(s), "SLEEP")
}
func (m *Machine) sample(ctx context.Context, d Disk, p HealthPolicy) Reading {
	args := []string{"--json=c", "--all"}
	if !p.Wake {
		args = append(args, "--nocheck=standby,2")
	}
	if !generationUnchanged([]Disk{d}) {
		return smartReading(d, p, nil, errIdentity, time.Now().UTC())
	}
	data, e := m.r.run(ctx, 20*time.Second, nil, smartctl, append(args, "/dev/"+d.Name)...)
	if !generationUnchanged([]Disk{d}) {
		e = errIdentity
	}
	return smartReading(d, p, data, e, time.Now().UTC())
}

func (m *Machine) beginHealth(ctx context.Context, manual bool) error {
	if !m.health.scan.TryLock() {
		return errors.New("健康扫描已在运行")
	}
	current := m.healthReport(true)
	p := current.Policy
	if !manual && (p.Interval == 0 || time.Since(current.Checked) >= 0 && time.Since(current.Checked) < time.Duration(p.Interval)*time.Hour) {
		m.health.scan.Unlock()
		return nil
	}
	m.health.mu.Lock()
	m.health.report.Running = true
	m.health.mu.Unlock()
	if manual {
		p.Wake = true
	}
	go func() {
		defer m.health.scan.Unlock()
		run, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		disks, err := diskInventory(run, m.r, !p.Wake)
		report := current
		report.Running = false
		report.Checked = time.Now().UTC()
		report.Problem = ""
		if err != nil {
			report.Problem = "无法更新设备清单，请检查主机代理"
		} else {
			report.Readings = nil
			prior := slices.Concat(current.Readings, current.Absent)
			for _, d := range disks {
				if !driveName.MatchString(d.Name) {
					continue
				}
				if run.Err() != nil {
					report.Problem = "扫描超时，保留上一次完整结果"
					report.Readings = current.Readings
					break
				}
				report.Readings = append(report.Readings, trackFailure(m.sample(run, d, p), prior))
			}
			if report.Problem == "" {
				report.Absent = absentFaults(prior, report.Readings)
				report.Previous = append(slices.Clone(current.Readings), current.Previous...)
				report.Previous = report.Previous[:min(256, len(report.Previous))]
			}
		}
		m.health.mu.Lock()
		defer m.health.mu.Unlock()
		if err = secure.Save(m.healthPath(), report); err != nil {
			report.Problem = "无法写入健康记录，请检查系统盘"
			log.Print(report.Problem)
		}
		m.health.report = report
	}()
	return nil
}

func (m *Machine) scanAction(ctx context.Context, req Request) (Reply, error) {
	var err error
	switch req.Op {
	case "smart-settings":
		err = m.healthSettings(req.Health)
	case "smart-scan":
		if !available(smartctl) {
			return Reply{}, errors.New("未安装 smartmontools")
		}
		err = m.beginHealth(context.WithoutCancel(ctx), true)
	default:
		return Reply{}, os.ErrInvalid
	}
	info := m.healthReport(true)
	return Reply{Health: &info}, err
}
