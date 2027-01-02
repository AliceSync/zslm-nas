package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Replacement is a write-ahead record, saved before the first change to
// the array. Disks still describes the old set until verification passes.
// The pool registration (including FSID) stays stable across a replacement.
type Replacement struct {
	Index   int       `json:"index"`
	Disk    Disk      `json:"disk"`
	Started time.Time `json:"started"`
	Checked string    `json:"checked,omitempty"`
}

type Recovery struct {
	Step       string    `json:"step"`
	Detail     string    `json:"detail"`
	Failed     *Disk     `json:"failed,omitempty"`
	Target     *Disk     `json:"target,omitempty"`
	Candidates []Disk    `json:"candidates,omitempty"`
	Progress   string    `json:"progress,omitempty"`
	Rate       int64     `json:"rateKiB,omitempty"`
	Seconds    int64     `json:"seconds,omitempty"`
	Token      string    `json:"token,omitempty"`
	Expires    time.Time `json:"expires,omitzero"`
}

type repairProbe struct {
	Recovery
	old     int
	members []Disk
	// Kernel names and the ZFS numeric leaf GUID are derived on the host,
	// never accepted from a browser or stored as reusable command arguments.
	array     Array
	fault     string
	faultDisk Disk // live MD identity, distinct from a possibly stale record
}
type replacementTicket struct {
	owner, name, fingerprint string
	until                    time.Time
}

var (
	errRebuild     = errors.New("成员身份、阵列状态或存储池已变化，请重新诊断")
	errReplacement = errors.New("仅支持一个明确的故障位置。请保留全部磁盘并核实阵列、备份与故障记录")
	errRebuilding  = errors.New("换盘流程尚未完成，请到「检查与修复」核对重建状态")
)

func redundant(level string) bool {
	return isMD(level) && level != "0" || isZFS(level) && level != "zfs" && level != "zfs-stripe"
}
func (v Volume) nextSet() (Volume, error) {
	p := v.Replacement
	if p == nil {
		return v, nil
	}
	if !redundant(v.Level) || p.Started.IsZero() || p.Index < 0 || p.Index >= len(v.Disks) || !replacementSize(v.Disks[p.Index], p.Disk) ||
		slices.ContainsFunc(v.Disks, func(d Disk) bool { return overlaps(d, p.Disk) }) {
		return Volume{}, errIdentity
	}
	v.Disks = slices.Clone(v.Disks)
	v.Disks[p.Index] = p.Disk
	v.Replacement = nil
	return v, nil
}

func replacementSize(old, d Disk) bool {
	return validIdentity(old) && validIdentity(d) && driveName.MatchString(d.Name) && d.DataPartition == "" && d.Sector == old.Sector && d.Size >= old.Size && d.Size <= 1<<58
}
func replacementChoices(old Disk, all []Disk, volumes []Volume, health HealthReport) ([]Disk, error) {
	disks := slices.Clone(all)
	if e := reserveRecorded(volumes, disks); e != nil {
		return nil, e
	}
	out := []Disk{}
	for _, d := range disks {
		if !replacementSize(old, d) || d.Blocked != "" || d.FSType != "" || len(d.Mounts) > 0 || overlaps(old, d) {
			continue
		}
		if _, state := resolveMember(d, all); state != "matched" {
			continue
		}
		if smartRisk(Volume{Disks: []Disk{d}}, health) == "" {
			out = append(out, d)
		}
	}
	return out, nil
}
func (p repairProbe) seal(v Volume, d Disk) string {
	raw, _ := json.Marshal([]any{v.RegistrationID(), v.Disks, v.Replacement, p.old, p.members, p.fault, p.faultDisk, p.array.Device, p.array.UUID, d})
	return secure.Digest(string(raw))
}
func (m *Machine) ticket(now time.Time, r Request, fingerprint string, report *Recovery) error {
	if r.Owner == "" || fingerprint == "" {
		return errPlan
	}
	if r.Op == "replace" {
		t, ok := m.replacementTickets[r.Token]
		delete(m.replacementTickets, r.Token)
		if !ok || !t.until.After(now) || r.Owner != t.owner || r.Name != t.name || fingerprint != t.fingerprint {
			return errRebuild
		}
		return nil
	}
	if r.Op != "replace-plan" {
		return errPlan
	}
	if m.replacementTickets == nil {
		m.replacementTickets = map[string]replacementTicket{}
	}
	for k, t := range m.replacementTickets {
		if !t.until.After(now) || r.Owner == t.owner {
			delete(m.replacementTickets, k)
		}
	}
	if len(m.replacementTickets) >= 64 {
		return errPlan
	}
	report.Token, report.Expires = secure.Random(32), now.Add(2*time.Minute)
	m.replacementTickets[report.Token] = replacementTicket{r.Owner, r.Name, fingerprint, report.Expires}
	return nil
}

// An add/replace can return before the kernel publishes a consistent set
// of members. Only a read-only status observation can be repeated. Do not
// retry a command, an identity mismatch, an I/O error or a failed check.
func recheckTopology(op string, v Volume, err error, now time.Time) bool {
	if op != "recovery-status" || v.Replacement == nil || v.Replacement.Checked != "" || err != errRebuild && err != errReplacement {
		return false
	}
	elapsed := now.Sub(v.Replacement.Started)
	return elapsed >= 0 && elapsed < 90*time.Second
}

func (m *Machine) recoveryRequest(ctx context.Context, r Request) (Reply, error) {
	if !volumeName.MatchString(r.Name) || r.Name == "local" || r.Owner == "" {
		return Reply{}, errPlan
	}
	var v Volume
	if secure.Load(m.recordFile(r.Name), &v) != nil || v.Name != r.Name || !redundant(v.Level) || v.Stage != "ready" && v.Stage != "offline" || !validRecoveryVolume(v) {
		return Reply{}, errRebuild
	}
	if err := m.fsAllowed(ctx, v, false); err != nil {
		return Reply{}, err
	}
	if m.registry.HasMarker(v.Name) {
		return Reply{}, errors.New("该池仍在提供文件服务，禁止更换成员。请先核对健康状态")
	}
	reason := m.protected(v.Name)
	if strings.HasPrefix(reason, "保护记录异常") {
		return Reply{}, errPlan
	}
	if err := backendAvailable(v.Level, features()); err != nil {
		return Reply{}, err
	}
	if r.Op == "recovery-open" {
		if v.LabelVersion() != r.Token {
			return Reply{}, errPlan
		}
		return Reply{}, m.openRecovery(ctx, v)
	}
	p, e := m.probeReplacement(ctx, v)
	for _, delay := range []time.Duration{350 * time.Millisecond, 900 * time.Millisecond} {
		if !recheckTopology(r.Op, v, e, time.Now()) {
			break
		}
		log.Printf("存储池 %s 换盘后成员状态未稳定，稍后重新读取：%v", v.Name, e)
		select {
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		case <-time.After(delay):
		}
		p, e = m.probeReplacement(ctx, v)
	}
	if e != nil {
		return Reply{}, e
	}
	if r.Op == "recovery-status" {
		p.Token = v.LabelVersion()
		return Reply{Recovery: &p.Recovery}, nil
	}
	if r.Op == "recovery-check" {
		if r.Token != v.LabelVersion() || p.Step != "verify" || v.Replacement == nil || reason == "" {
			return Reply{}, errRebuild
		}
		return Reply{}, m.verifyReplacement(ctx, v, p)
	}
	if p.Step != "select" || len(r.Disks) != 1 || p.old < 0 || p.old >= len(v.Disks) {
		return Reply{}, errReplacement
	}
	i := slices.IndexFunc(p.Candidates, func(d Disk) bool { return d.Name == r.Disks[0] })
	if i < 0 {
		return Reply{}, errors.New("请选择空闲、健康且容量和扇区符合要求的整盘")
	}
	d := p.Candidates[i]
	if e = m.checkDrive(ctx, d); e != nil {
		return Reply{}, fmt.Errorf("替换盘核验失败：%w", e)
	}
	p.Target = &d
	if e = m.ticket(time.Now(), r, p.seal(v, d), &p.Recovery); e != nil {
		return Reply{}, e
	}
	if r.Op == "replace-plan" {
		return Reply{Recovery: &p.Recovery}, nil
	}
	if e := ctx.Err(); e != nil {
		return Reply{}, e
	}
	tx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	if reason == "" {
		if _, mounted := mountInfo(filepath.Join(m.volumes, v.Name)); mounted {
			return Reply{}, errRebuild
		}
		m.protect(tx, v, "正在更换成员，须完成一致性检查后再恢复")
		if m.protected(v.Name) == "" {
			return Reply{}, errPlan
		}
	}
	if v.Replacement == nil {
		v.Replacement = &Replacement{Index: p.old, Disk: d, Started: time.Now().UTC()}
		if _, e = v.nextSet(); e != nil {
			return Reply{}, e
		}
		if e = secure.Save(m.recordFile(v.Name), v); e != nil {
			return Reply{}, e
		}
	} else if v.Replacement.Index != p.old || !overlaps(v.Replacement.Disk, d) {
		return Reply{}, errIdentity
	}
	log.Printf("存储池 %s 成员 %d 开始换盘 %s → %s", v.Name, p.old+1, driveID(*p.Failed), driveID(d))
	if e = m.replaceDisk(tx, v, p, d); e != nil {
		log.Printf("存储池 %s 换盘未确认，保留保护和目标登记：%v", v.Name, e)
		return Reply{}, fmt.Errorf("换盘结果未确认，请刷新诊断，不要格式化新旧磁盘：%w", e)
	}
	m.checks.Delete(v.UUID)
	return Reply{}, nil
}

func validRecoveryVolume(v Volume) bool {
	if len(v.Disks) < 2 || len(v.Disks) > 16 || dataDisks(v.Level, len(v.Disks)) <= 0 || validFormat(v.Level, v.Filesystem, v.Name) != nil {
		return false
	}
	if _, e := v.nextSet(); e != nil {
		return false
	}
	for i, d := range v.Disks {
		if !validIdentity(d) || d.DataPartition != "" || !driveName.MatchString(d.Name) || slices.ContainsFunc(v.Disks[:i], func(o Disk) bool { return overlaps(o, d) }) {
			return false
		}
	}
	if isZFS(v.Level) {
		return guid(v.UUID) && guid(v.FSID)
	}
	return uuid.MatchString(v.UUID) && uuid.MatchString(v.FSID)
}
func (m *Machine) probeReplacement(ctx context.Context, v Volume) (repairProbe, error) {
	var p repairProbe
	p.old = -1
	if !validRecoveryVolume(v) || m.registry.HasMarker(v.Name) {
		return p, errRebuild
	}
	if v.Replacement != nil {
		p.old = v.Replacement.Index
		p.Failed = &v.Disks[p.old]
		p.Target = &v.Replacement.Disk
	}
	all, e := readDisks(ctx, m.r)
	if e != nil {
		return p, e
	}
	if isZFS(v.Level) {
		e = m.probeZFS(ctx, v, all, &p)
	} else {
		e = m.probeMD(ctx, v, all, &p)
	}
	if e != nil {
		return p, e
	}
	if p.Step != "select" {
		return p, nil
	}
	if p.old < 0 || p.old >= len(v.Disks) || len(p.members) != len(v.Disks)-1 {
		return p, errReplacement
	}
	if !generationUnchanged(p.members) || smartRisk(Volume{Disks: p.members}, m.healthReport(false)) != "" {
		return p, errors.New("其余成员身份有变化或存在 SMART 故障，拒绝启动重建")
	}
	vs, e := m.savedVolumes()
	if e != nil {
		return p, e
	}
	p.Failed = &v.Disks[p.old]
	p.Detail = "已确认一个故障位置。更换时保留旧盘，重建后仍须检查并手动恢复。"
	// A previous process may have stopped before submitting the command.
	// Only the same still blank target is eligible for an explicit retry.
	if pending := v.Replacement; pending != nil {
		if pending.Index != p.old || pending.Checked != "" {
			return p, errRebuild
		}
		target, state := resolveMember(pending.Disk, all)
		if state != "matched" {
			return p, errors.New("已登记的替换盘离线或身份异常，禁止改用其他盘")
		}
		for i := range vs {
			if vs[i].Name == v.Name {
				vs[i].Replacement = nil
			}
		}
		choices, e := replacementChoices(*p.Failed, all, vs, m.healthReport(false))
		if e != nil {
			return p, e
		}
		if !slices.ContainsFunc(choices, func(d Disk) bool { return target.Name == d.Name }) {
			return p, errRebuild
		}
		p.Candidates = []Disk{target}
		p.Detail = "上次提交中断，原故障位置未变。只能重新检查并使用已登记的同一块空盘。"
		return p, nil
	}
	p.Candidates, e = replacementChoices(*p.Failed, all, vs, m.healthReport(false))
	return p, e
}
func (m *Machine) replaceDisk(ctx context.Context, v Volume, p repairProbe, d Disk) error {
	current, e := m.probeReplacement(ctx, v)
	if e != nil {
		return e
	}
	if current.Step != "select" || current.old != p.old || current.fault != p.fault || !reflect.DeepEqual(current.faultDisk, p.faultDisk) || !reflect.DeepEqual(current.members, p.members) || current.array.Device != p.array.Device {
		return errRebuild
	}
	if !slices.ContainsFunc(current.Candidates, func(n Disk) bool { return reflect.DeepEqual(n, d) }) {
		return errIdentity
	}
	if !isZFS(v.Level) && p.fault != "" {
		// The failed device is idle, explicitly marked faulty by the kernel
		// and matched by its original serial. Never issue --fail on a good disk.
		if p.faultDisk.Name != p.fault || !generationUnchanged([]Disk{p.faultDisk, d}) || !generationUnchanged(p.members) ||
			diskField(p.array.Device, "md/uuid") != v.UUID || diskField(p.array.Device, "md/dev-"+p.fault+"/state") != "faulty" ||
			diskField(p.array.Device, "md/degraded") != "1" || diskField(p.array.Device, "md/sync_action") != "idle" {
			return errRebuild
		}
		if _, e = m.r.run(ctx, 25*time.Second, nil, mdadm, "--manage", "/dev/"+p.array.Device, "--remove", "/dev/"+p.fault); e != nil {
			return e
		}
		current, e = m.probeReplacement(ctx, v)
		if e != nil {
			return e
		}
		if current.Step != "select" || current.fault != "" || current.old != p.old || current.array.Device != p.array.Device || !reflect.DeepEqual(current.members, p.members) {
			return errRebuild
		}
	}
	if e = m.checkDrive(ctx, d); e != nil {
		return e
	}
	f, e := openDrive(d, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	if !generationUnchanged(p.members) || m.registry.HasMarker(v.Name) || m.protected(v.Name) == "" {
		return errIdentity
	}
	if e = m.consumeReleases([]Disk{d}); e != nil {
		return e
	}
	if !generationUnchanged([]Disk{d}) || !generationUnchanged(p.members) {
		return errIdentity
	}
	if isZFS(v.Level) {
		if !guid(p.fault) {
			return errIdentity
		}
		_, e = m.r.run(ctx, 90*time.Second, nil, zpool, "replace", poolName(v.Name), p.fault, "/dev/"+d.Name)
	} else {
		if diskField(p.array.Device, "md/uuid") != v.UUID || diskField(p.array.Device, "md/degraded") != "1" || diskField(p.array.Device, "md/sync_action") != "idle" {
			return errRebuild
		}
		_, e = m.r.run(ctx, 60*time.Second, nil, mdadm, "--manage", "/dev/"+p.array.Device, "--add-spare", "/dev/"+d.Name)
	}
	return e
}
