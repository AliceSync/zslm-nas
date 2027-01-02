package host

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const fsckExt4 = "/usr/sbin/e2fsck"

var errBusyFS = errors.New("文件系统离线维护中，暂不能挂载、改动此池或关机")
var errVerifyFS = errors.New("此池尚未通过离线检查，请在「检查与修复」核对并重新检查")

// Reports are written by the job itself. Only the current registration can
// read them. User paths and command arguments are deliberately absent.
type FSReport struct {
	ID           string    `json:"id"`
	Registration string    `json:"registration"`
	Boot         string    `json:"boot"`
	Pin          string    `json:"pin"`
	Status       string    `json:"status"`
	Repair       bool      `json:"repair"`
	Started      time.Time `json:"started"`
	Ended        time.Time `json:"ended,omitzero"`
	Text         string    `json:"text,omitempty"`
}

func (j FSReport) busy() bool {
	return j.Status == "queued" || j.Status == "checking" || j.Status == "repairing" || j.Status == "verifying"
}
func (m *Machine) fsFile(name string) string { return filepath.Join(m.db, "fscheck-"+name+".json") }
func (m *Machine) fsRead(v Volume) (FSReport, error) {
	var j FSReport
	if m.db == "" || isZFS(v.Level) {
		return j, nil
	}
	e := secure.LoadBounded(m.fsFile(v.Name), &j, 64<<10)
	if os.IsNotExist(e) {
		return FSReport{}, nil
	}
	if e != nil || !secure.Hex(j.ID, 16) || !secure.Hex(j.Pin, 32) || !uuid.MatchString(j.Boot) || !secure.Hex(j.Registration, 32) || j.Started.IsZero() || !j.busy() && !slices.Contains([]string{"clean", "damaged", "error"}, j.Status) {
		return FSReport{}, errVerifyFS
	}
	if j.Registration != v.RegistrationID() {
		return FSReport{}, nil
	}
	return j, nil
}
func (m *Machine) fsReport(ctx context.Context, v Volume) FSReport {
	j, e := m.fsRead(v)
	if e != nil {
		return FSReport{Status: "unknown", Text: e.Error()}
	}
	if !j.busy() {
		return j
	}
	stopped := j.Boot != field("/proc/sys/kernel/random/boot_id")
	if !stopped && time.Since(j.Started) > 20*time.Second {
		state, err := m.r.run(ctx, 4*time.Second, nil, systemctl, "show", "--value", "--property=ActiveState", "zslm-nas-fscheck@"+v.Name+".service")
		stopped = err == nil && slices.Contains([]string{"inactive", "failed"}, strings.TrimSpace(string(state)))
	}
	if stopped {
		// A worker may have committed its report just before the service exited.
		if fresh, e := m.fsRead(v); e == nil && fresh.ID == j.ID && !fresh.busy() {
			return fresh
		}
		j.Status = "interrupted"
		j.Text = "上次检查或修复被中断，请保持离线并重新检查。"
	}
	return j
}
func (m *Machine) fsList(ctx context.Context, vs []Volume) map[string]FSReport {
	out := map[string]FSReport{}
	for _, v := range vs {
		if j := m.fsReport(ctx, v); j.Status != "" {
			// Inventory is polled and bounded. Detailed output is opt-in.
			j.Text = ""
			out[v.Name] = j
		}
	}
	return out
}
func (m *Machine) fsAllowed(ctx context.Context, v Volume, mounting bool) error {
	j := m.fsReport(ctx, v)
	if j.busy() || j.Status == "unknown" {
		return errBusyFS
	}
	if mounting && j.Status != "" && j.Status != "clean" {
		return errVerifyFS
	}
	return nil
}

func fsCommand(format string, repair bool) (string, []string, error) {
	switch format {
	case "ext4":
		if repair {
			return fsckExt4, []string{"-f", "-p"}, nil
		}
		return fsckExt4, []string{"-f", "-n"}, nil
	case "xfs":
		args := []string{"-m", "256"}
		if !repair {
			args = append(args, "-n")
		}
		return repairXFS, args, nil
	default:
		return "", nil, errPlan
	}
}

type fsDevice struct {
	source, pin string
	disks       []Disk
}

func (m *Machine) fsDevice(ctx context.Context, v Volume) (fsDevice, error) {
	var d fsDevice
	if !volumeName.MatchString(v.Name) || v.Name == "local" || v.Stage != "offline" || v.Replacement != nil || !blockFormat(v.format()) || !uuid.MatchString(v.FSID) || m.registry.HasMarker(v.Name) {
		return d, errors.New("请先正常卸载 ext4 或 XFS 存储池并结束重建")
	}
	if _, mounted := mountInfo(filepath.Join(m.volumes, v.Name)); mounted {
		return d, errBusyFS
	}
	var e error
	if v.Level == "single" {
		d.disks, e = m.resolve(ctx, v)
		if e != nil || len(d.disks) != 1 || len(d.disks[0].Mounts) != 0 {
			return d, errIdentity
		}
		f, e := openDrive(d.disks[0], syscall.O_EXCL)
		if e != nil {
			return d, e
		}
		f.Close()
		d.source = "/dev/" + d.disks[0].Name
	} else {
		a, err := findArray(v, readArrays())
		if err != nil || !isMD(v.Level) || mountCandidate(v, a) != nil || exclusiveMD(&a) != nil {
			return d, errIdentity
		}
		d.disks, e = m.currentMembers(ctx, v, a)
		if e != nil {
			return d, e
		}
		d.source = "/dev/" + a.Device
	}
	if id, e := m.filesystemID(ctx, d.source, v.format()); e != nil || v.FSID != id || !generationUnchanged(d.disks) {
		return d, errFSID
	}
	d.pin = secure.Digest(v.RegistrationID() + d.source + checkTag(v, d.disks))
	return d, nil
}

func (m *Machine) fsRequest(ctx context.Context, r Request) (Reply, error) {
	if !volumeName.MatchString(r.Name) || r.Name == "local" {
		return Reply{}, errPlan
	}
	var v Volume
	if secure.Load(m.recordFile(r.Name), &v) != nil || v.Name != r.Name || isZFS(v.Level) {
		return Reply{}, errIdentity
	}
	last := m.fsReport(ctx, v)
	if r.Op == "fs-result" {
		return Reply{FSResult: &last}, nil
	}
	if last.busy() || last.Status == "unknown" {
		return Reply{}, errBusyFS
	}
	repair := r.Op == "fs-repair"
	if !repair && (r.Op != "fs-check" || r.Token != v.LabelVersion()) {
		return Reply{}, errPlan
	}
	if repair && (last.Status != "damaged" || last.ID != r.Token || r.Token == "" || last.Boot != field("/proc/sys/kernel/random/boot_id") || smartRisk(v, m.healthReport(false)) != "") {
		return Reply{}, errors.New("请先在本次开机完成离线检查，并排除硬件故障")
	}
	device, e := m.fsDevice(ctx, v)
	if e != nil {
		return Reply{}, e
	}
	if repair && last.Pin != device.pin {
		return Reply{}, errIdentity
	}
	cmd, _, e := fsCommand(v.format(), repair)
	if e != nil || !available(cmd) {
		return Reply{}, errors.New("缺少文件系统维护工具，请先在存储管理安装相应组件")
	}
	job := FSReport{ID: secure.Random(16), Registration: v.RegistrationID(), Boot: field("/proc/sys/kernel/random/boot_id"), Status: "queued", Started: time.Now().UTC(), Repair: repair, Pin: device.pin}
	if !uuid.MatchString(job.Boot) || ctx.Err() != nil {
		return Reply{}, errPlan
	}
	if e = secure.Save(m.fsFile(v.Name), job); e != nil {
		return Reply{}, e
	}
	tx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if _, e = m.r.run(tx, 12*time.Second, nil, systemctl, "start", "--no-block", "zslm-nas-fscheck@"+v.Name+".service"); e != nil {
		// A late systemd acknowledgement is not evidence that the worker stopped.
		return Reply{}, fmt.Errorf("服务提交未确认，请查看离线检查状态：%w", e)
	}
	return Reply{FSResult: &job}, nil
}

// Client disconnects and agent updates must not kill a filesystem repair.
// The unit accepts only a pool identifier, reopens a queued record from this
// boot, and validates the device again just before each tool invocation.
func (m *Machine) MaintainFilesystem(name string) (err error) {
	if os.Geteuid() != 0 || !volumeName.MatchString(name) || name == "local" {
		return os.ErrPermission
	}
	var v Volume
	if secure.Load(m.recordFile(name), &v) != nil || v.Name != name {
		return errIdentity
	}
	lock, e := appliance.LockPackageUse(m.db, false)
	if e != nil {
		return e
	}
	defer lock.Close()
	j, e := m.fsRead(v)
	if e != nil || j.Status != "queued" || j.Boot != field("/proc/sys/kernel/random/boot_id") || time.Since(j.Started) > 2*time.Minute {
		return errPlan
	}
	file := m.fsFile(name)
	persist := func() error {
		current, e := m.fsRead(v)
		if e != nil || current.ID != j.ID {
			return errPlan
		}
		return secure.Save(file, j)
	}
	j.Status = "checking"
	if err = persist(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			j.Status = "error"
			j.Text = fsText(j.Text + "\n" + err.Error())
		}
		j.Ended = time.Now().UTC()
		log.Printf("存储池 %s 离线维护 %s · %s", name, j.ID, j.Status)
		err = errors.Join(err, persist())
	}()
	run := func(write bool) (bool, error) {
		ctx := context.Background()
		dev, e := m.fsDevice(ctx, v)
		if e != nil || dev.pin != j.Pin {
			return false, errIdentity
		}
		if write && smartRisk(v, m.healthReport(false)) != "" {
			return false, errIdentity
		}
		command, args, e := fsCommand(v.format(), write)
		if e != nil || !generationUnchanged(dev.disks) {
			return false, errIdentity
		}
		out, code, e := fsExecute(command, append(args, dev.source))
		if e != nil {
			return false, e
		}
		j.Text = fsText(j.Text + fmt.Sprintf("\n%s · 退出码 %d\n%s", filepath.Base(command), code, out))
		return fsOutcome(v.format(), write, code, out)
	}
	if j.Repair {
		// Re-read the volume. Never write solely on the basis of a prior report.
		healthy, e := run(false)
		if e != nil {
			return e
		}
		if !healthy {
			j.Status = "repairing"
			if e = persist(); e != nil {
				return e
			}
			if _, e = run(true); e != nil {
				return e
			}
		}
		j.Status = "verifying"
		if e = persist(); e != nil {
			return e
		}
	}
	ok, e := run(false)
	if e != nil {
		return e
	}
	if !ok {
		j.Status = "damaged"
		return nil
	}
	after, e := m.fsDevice(context.Background(), v)
	if e != nil || after.pin != j.Pin {
		return errIdentity
	}
	j.Status = "clean"
	return nil
}

// In particular xfs_repair returns 1 both on corruption (-n) and for
// runtime errors. Require completion of the final pass in the C locale.
func fsOutcome(format string, write bool, code int, out string) (bool, error) {
	switch {
	// e2fsck 1.47.2 can exit 0 for an uncorrected free-block counter.
	// With LANG=C/LC_ALL=C, an unanswered repair prompt is never clean.
	case format == "ext4" && !write && (code == 0 || code == 4) && strings.Contains(out, "? no"):
		return false, nil
	case code == 0, write && format == "ext4" && code == 1:
		return true, nil
	case !write && format == "ext4" && code == 4:
		return false, nil
	case format == "xfs" && !write && code == 1 && strings.Contains(out, "Phase 7 -") && strings.Contains(out, "No modify flag set, skipping filesystem flush and exiting."):
		return false, nil
	case format == "xfs" && code == 2:
		return false, errors.New("XFS 日志需要回放。请保留原盘并离线核对，不会清除日志")
	default:
		return false, errors.New("工具未能安全完成操作。请保留备份，检查磁盘及服务日志")
	}
}

func fsText(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 8192 {
		s = "…\n" + strings.ToValidUTF8(s[len(s)-8120:], "�")
	}
	return strings.TrimSpace(s)
}
func fsExecute(cmd string, args []string) (string, int, error) {
	c := exec.Command(cmd, args...)
	c.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin", "HOME=/"}
	out := &capped{limit: 128 << 10}
	c.Stdout = out
	c.Stderr = out
	e := c.Run()
	if c.ProcessState == nil || !c.ProcessState.Exited() {
		return out.buf.String(), -1, errors.Join(e, errors.New("离线工具异常退出"))
	}
	if out.exceeded {
		return "", -1, errors.New("工具报告过长，不能判定检查通过。请先核对备份并由管理员离线诊断")
	}
	return out.buf.String(), c.ProcessState.ExitCode(), nil
}
