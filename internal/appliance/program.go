package appliance

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/version"
)

const programRecord = "program-update.json"

var errProgram = errors.New("更新预览已过期或所属会话已改变，请重新选择发行文件")

type ProgramStatus struct {
	CanApply bool           `json:"canApply,omitempty"`
	Signer   string         `json:"signer,omitempty"`
	Report   *ProgramReport `json:"report,omitempty"`
}
type ProgramReport struct {
	ProgramPreview
	Status  string    `json:"status"`
	Message string    `json:"message,omitempty"`
	Started time.Time `json:"started,omitzero"`
	Ended   time.Time `json:"ended,omitzero"`
}
type programJob struct {
	ProgramReport
	Boot  string `json:"boot"`
	Owner string `json:"owner"`
	Base  string `json:"base"`
}

func (j programJob) busy() bool { return j.Status == "queued" || j.Status == "installing" }
func (j programJob) valid(owner, id string) bool {
	return owner != "" && secure.Hex(id, 16) && id == j.ID && j.Owner == secure.Digest(owner) && j.Status == "prepared" &&
		j.Boot != "" && bootID() == j.Boot && j.Base == version.Current().ID && time.Now().Before(j.Expires)
}
func programUnit(id string) string { return "zslm-nas-program@" + id + ".service" }

func (m *Engine) programState(ctx context.Context) (programJob, error) {
	var j programJob
	if e := secure.LoadBounded(m.file(programRecord), &j, 16384); os.IsNotExist(e) {
		return programJob{}, nil
	} else if e != nil || !secure.Hex(j.ID, 16) {
		return programJob{}, errors.New("无法核实程序更新记录，请检查主机日志")
	}
	if j.busy() {
		stopped := j.Boot != bootID()
		if !stopped && time.Since(j.Started) > 30*time.Second {
			state, e := m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", programUnit(j.ID))
			stopped = e == nil && (state == "inactive" || state == "failed")
		}
		if stopped {
			j.Status = "interrupted"
			j.Message = "上次更新已中断，请检查 dpkg 和实际构建信息"
		}
	}
	if j.Status == "prepared" && (j.Boot != bootID() || !time.Now().Before(j.Expires)) {
		j.Status = "expired"
	}
	return j, nil
}
func (m *Engine) programReady(ctx context.Context) error {
	if m.stopping() {
		return errors.New("正在关机")
	}
	if e := m.noTrial(); e != nil {
		return e
	}
	if _, e := os.Stat(m.file("enrolled")); e != nil {
		return os.ErrPermission
	}
	r, e := m.readReport(ctx, true)
	if e != nil || r.Status == "queued" || r.Status == "running" {
		return errors.New("请等待操作系统维护任务结束")
	}
	return m.checkRoom(MaxProgramUpload, 256<<20, false)
}

func (m *Engine) programOrder(ctx context.Context, info ProgramPreview) error {
	if info.Version == version.Number {
		if !version.NewerBuild(version.Current(), info.At, info.Source) {
			return errOrder
		}
	} else if _, e := m.quick(ctx, dpkg, "--compare-versions", info.Version, "gt", version.Number); e != nil {
		return errOrder
	}
	installed, e := m.quick(ctx, "/usr/bin/dpkg-query", "--show", "--showformat=${db:Status-Abbrev}:${Version}:${Architecture}", "zslm-nas")
	if e != nil || installed != "ii :"+version.Number+":amd64" {
		return errors.New("已安装包与运行版本不一致，请先检查 dpkg 状态")
	}
	return nil
}

func (m *Engine) programDir(id string) string { return m.file("program-" + id) }
func (m *Engine) PrepareProgram(ctx context.Context, owner, contentType string, body io.Reader) (ProgramPreview, error) {
	var empty ProgramPreview
	if os.Geteuid() != 0 || !Enabled() || owner == "" {
		return empty, os.ErrPermission
	}
	if _, _, e := m.signer(); e != nil {
		return empty, e
	}
	// An upload must not hold the maintenance or shutdown lock. Bound
	// temporary use to one incoming archive plus the previous preview.
	gate, e := os.OpenFile(m.file("program-upload.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return empty, e
	}
	defer gate.Close()
	if syscall.Flock(int(gate.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return empty, errors.New("另一个程序包正在验证")
	}
	// A process crash may leave a partial upload. Under the upload gate
	// remove only our own generated directories that have no live record.
	prev, e := m.programState(ctx)
	if e != nil {
		return empty, e
	}
	if prev.busy() {
		return empty, errors.New("程序正在更新")
	}
	entries, e := os.ReadDir(m.Dir)
	if e != nil {
		return empty, e
	}
	for _, entry := range entries {
		leftover, ok := strings.CutPrefix(entry.Name(), "program-")
		if ok && secure.Hex(leftover, 16) && leftover != prev.ID && entry.IsDir() {
			if e = os.RemoveAll(m.programDir(leftover)); e != nil {
				return empty, e
			}
		}
	}
	space, e := SystemVolume(m.Dir)
	if e != nil {
		return empty, e
	}
	if e = requireCapacity(space, MaxProgramUpload, maxProgramDeb, false); e != nil {
		return empty, e
	}
	if e = m.checkRoom(MaxProgramUpload, maxProgramDeb, false); e != nil {
		return empty, e
	}
	id := secure.Random(16)
	dir := m.programDir(id)
	if e = os.Mkdir(dir, 0700); e != nil {
		return empty, e
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(dir)
		}
	}()
	name, e := receiveProgram(ctx, dir, contentType, body)
	if e != nil {
		return empty, e
	}
	lock, e := m.exclusive()
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	old, e := m.programState(ctx)
	if e != nil {
		return empty, e
	}
	if old.busy() {
		return empty, errors.New("程序正在更新")
	}
	if e = m.programReady(ctx); e != nil {
		return empty, e
	}
	plan, e := m.authenticateProgram(ctx, dir, name)
	if e != nil {
		return empty, e
	}
	if e = m.programOrder(ctx, plan); e != nil {
		return empty, e
	}
	if _, e = m.quick(ctx, dpkg, "--no-act", "--refuse-downgrade", "--install", filepath.Join(dir, "candidate.deb")); e != nil {
		return empty, errors.New("Debian 包预检未通过，请核对依赖和软件包锁")
	}
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	plan.ID = id
	plan.Expires = time.Now().UTC().Add(10 * time.Minute)
	j := programJob{ProgramReport: ProgramReport{ProgramPreview: plan, Status: "prepared"}, Owner: secure.Digest(owner), Boot: bootID(), Base: version.Current().ID}
	if j.Boot == "" {
		return empty, os.ErrInvalid
	}
	if e = secure.Save(m.file(programRecord), j); e != nil {
		return empty, e
	}
	keep = true
	if old.ID != "" && old.ID != id {
		_ = os.RemoveAll(m.programDir(old.ID))
	}
	return plan, nil
}

func (m *Engine) Program(ctx context.Context, action, owner, id string) (ProgramStatus, error) {
	var result ProgramStatus
	if !Enabled() || os.Geteuid() != 0 || owner == "" {
		return result, os.ErrPermission
	}
	if action == "status" {
		_, result.Signer, _ = m.signer()
		job, e := m.programState(ctx)
		if e != nil {
			return result, e
		}
		if job.ID != "" {
			result.Report = &job.ProgramReport
			result.CanApply = job.valid(owner, job.ID) && result.Signer != "" && result.Signer == job.Signer
		}
		return result, nil
	}
	lock, e := m.exclusive()
	if e != nil {
		return result, e
	}
	defer lock.Close()
	j, e := m.programState(ctx)
	if e != nil {
		return result, e
	}
	if !secure.Hex(id, 16) || j.ID != id || j.busy() {
		return result, errProgram
	}
	if action == "discard" {
		if e = os.Remove(m.file(programRecord)); e != nil {
			return result, e
		}
		return result, os.RemoveAll(m.programDir(j.ID))
	}
	if action != "install" || !j.valid(owner, id) {
		return result, errProgram
	}
	if e = m.programReady(ctx); e != nil {
		return result, e
	}
	if _, pin, e := m.signer(); e != nil || pin != j.Signer {
		return result, errSigner
	}
	if e = m.programOrder(ctx, j.ProgramPreview); e != nil {
		return result, e
	}
	gate, e := LockPackageUse(m.Dir, true)
	if e != nil {
		return result, e
	}
	defer gate.Close()
	j.Started = time.Now().UTC()
	j.Status = "queued"
	if e = secure.Save(m.file(programRecord), j); e != nil {
		return result, e
	}
	if _, e = m.quick(context.WithoutCancel(ctx), systemctl, "start", "--no-block", programUnit(id)); e != nil {
		return result, errors.New("尚未确认任务是否启动，请查看作死Nas更新状态")
	}
	result.Report = &j.ProgramReport
	return result, nil
}

// systemd owns the installer. In particular, neither the requesting browser
// nor the two daemons restarted by postinst own dpkg's lifetime.
func (m *Engine) InstallProgram(id string) (err error) {
	if os.Geteuid() != 0 || !Enabled() || !secure.Hex(id, 16) {
		return os.ErrPermission
	}
	ctx := context.Background()
	var lock *os.File
	for range 50 {
		if lock, err = m.exclusive(); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	j, e := m.programState(ctx)
	if e != nil || j.ID != id || j.Status != "queued" || j.Boot != bootID() {
		return errProgram
	}
	dir := m.programDir(id)
	record := m.file(programRecord)
	defer func() {
		j.Ended = time.Now().UTC()
		j.Status = "success"
		j.Message = "安装完成，已核对 Debian 包、构建标识和管理服务"
		if err != nil {
			j.Status = "error"
			j.Message = err.Error()
		}
		log.Printf("程序更新 %s · %s · %s", j.ID, j.Build, j.Message)
		err = errors.Join(err, secure.Save(record, j), os.RemoveAll(dir))
	}()
	if time.Since(j.Started) > 2*time.Minute || !time.Now().Before(j.Expires) || j.Base != version.Current().ID {
		return errProgram
	}
	if e = m.programReady(ctx); e != nil {
		return e
	}
	allocation, e := LockAllocation(m.Dir)
	if e != nil {
		return e
	}
	defer allocation.Close()
	gate, e := LockPackageUse(m.Dir, true)
	if e != nil {
		return e
	}
	defer gate.Close()
	if e = m.programReady(ctx); e != nil {
		return e
	}
	if e = m.programOrder(ctx, j.ProgramPreview); e != nil {
		return e
	}
	name := "zslm-nas-" + j.Version + "-install-amd64.tar.gz"
	deb := filepath.Join(dir, "candidate.deb")
	// Recreate the candidate from the signed outer archive. Never trust
	// the staged .deb merely because an earlier preview accepted it.
	if e = os.Remove(deb); e != nil {
		return errProgram
	}
	info, e := m.authenticateProgram(ctx, dir, name)
	if e != nil {
		return e
	}
	info.ID, info.Expires = j.ID, j.Expires
	if info != j.ProgramPreview {
		return errProgram
	}
	if _, e = m.quick(ctx, dpkg, "--no-act", "--refuse-downgrade", "--install", deb); e != nil {
		return errors.New("Debian 软件包预检失败，未安装")
	}
	j.Status = "installing"
	if e = secure.Save(record, j); e != nil {
		return e
	}
	cmd := exec.Command(dpkg, "--refuse-downgrade", "--install", deb)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l"}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if e = cmd.Run(); e != nil {
		return fmt.Errorf("安装未完成，请检查 dpkg 和程序更新日志：%w", e)
	}
	actual, e := os.ReadFile(m.path("/usr/share/doc/zslm-nas/BUILD-INFO"))
	installed, ok := version.Parse(strings.TrimSpace(string(actual)))
	if e != nil || !ok || installed.ID != j.Build || installed.Source != j.Source {
		return errBuild
	}
	status, e := m.quick(ctx, "/usr/bin/dpkg-query", "--show", "--showformat=${db:Status-Abbrev}:${Version}:${Architecture}", "zslm-nas")
	if e != nil || status != "ii :"+j.Version+":amd64" {
		return errBuild
	}
	for _, unit := range []string{"zslm-nas-agent.service", "zslm-nas.service"} {
		if _, e = m.quick(ctx, systemctl, "is-active", "--quiet", unit); e != nil {
			return errors.New("程序包已安装，请在控制台检查 " + unit)
		}
	}
	return nil
}
