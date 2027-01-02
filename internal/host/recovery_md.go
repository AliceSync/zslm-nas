package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// A member can disappear completely, or stay attached as a faulty device.
// All surviving members must occupy distinct, in-sync slots. Metadata, names
// and the degraded counter alone cannot identify the disk that can be removed.
type mdSlot struct{ state, slot string }

func failedMD(v Volume, a Array, inv []Disk, slots map[string]mdSlot) (int, string, []Disk, error) {
	n := len(v.Disks)
	if n < 2 || !isMD(v.Level) || a.Degraded != 1 || a.Sync != "idle" || a.Level != "raid"+v.Level || !a.WritableState() || a.UUID != v.UUID || a.Size <= 0 || len(a.Disks) < n-1 || len(a.Disks) > n || len(slots) != len(a.Disks) {
		return -1, "", nil, errReplacement
	}
	seen := map[int]bool{}
	names := map[string]bool{}
	for _, name := range a.Disks {
		if names[name] || !driveName.MatchString(name) {
			return -1, "", nil, errIdentity
		}
		names[name] = true
	}
	ds, states := resolveMembers(v.Disks, inv)
	bad := -1
	fault := ""
	var members []Disk
	for i, st := range states {
		if st.State != "matched" && st.State != "missing" {
			return -1, "", nil, errIdentity
		}
		d := ds[i]
		if st.State == "missing" || !names[d.Name] {
			if bad != -1 {
				return -1, "", nil, errReplacement
			}
			bad = i
			continue
		}
		slot := slots[d.Name]
		delete(names, d.Name)
		switch slot.state {
		case "faulty":
			if bad != -1 {
				return -1, "", nil, errReplacement
			}
			bad = i
			fault = d.Name
		case "in_sync":
			index, e := strconv.Atoi(slot.slot)
			if e != nil || index < 0 || index >= n || seen[index] {
				return -1, "", nil, errIdentity
			}
			seen[index] = true
			members = append(members, d)
		default:
			return -1, "", nil, errReplacement
		}
	}
	if bad < 0 || len(names) != 0 || len(seen) != n-1 {
		return -1, "", nil, errReplacement
	}
	return bad, fault, members, nil
}

func (m *Machine) recoveryMount(v Volume, source string) (bool, error) {
	dir := filepath.Join(m.volumes, v.Name)
	b, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return false, e
	}
	raw := string(b)
	if _, mounted := parseMounts(raw, dir); !mounted {
		return false, nil
	}
	if !mountSource(dir, v.format(), source, true) {
		return true, errors.New("检测到未受保护或来源不符的挂载，禁止换盘")
	}
	// parseMounts only accepts writable publications. Here the recovery mount
	// must instead be read-only and the only path to this filesystem.
	dev := ""
	for line := range strings.Lines(raw) {
		f := strings.Fields(line)
		if len(f) < 10 || strings.HasPrefix(f[4], dir+"/") {
			return true, errIdentity
		}
		if f[4] == dir {
			if dev != "" || f[3] != "/" || !deviceNumber.MatchString(f[2]) {
				return true, errIdentity
			}
			dev = f[2]
		}
	}
	if dev == "" {
		return true, errIdentity
	}
	for line := range strings.Lines(raw) {
		f := strings.Fields(line)
		if f[2] == dev && f[4] != dir {
			return true, errors.New("此文件系统仍有其他挂载")
		}
	}
	return true, nil
}

func mdProgress(r *Recovery, a Array, rate string) {
	r.Progress = a.Progress
	n, e := strconv.ParseInt(rate, 10, 64)
	if e != nil || n <= 0 || n > 1<<42 {
		return
	}
	var done, total int64
	if _, e = fmt.Sscanf(a.Progress, "%d / %d", &done, &total); e != nil || total <= 0 || done < 0 || total < done {
		return
	}
	r.Rate = n
	r.Seconds = (total - done + 2*n - 1) / (2 * n) // 512 byte sectors and KiB/s
}
func (m *Machine) probeMD(ctx context.Context, v Volume, inv []Disk, p *repairProbe) error {
	arrays := readArrays()
	a, e := findArray(v, arrays)
	if e != nil {
		if slices.ContainsFunc(arrays, func(other Array) bool { return other.UUID == v.UUID }) {
			return errIdentity
		}
		p.Step = "open"
		p.Detail = "内核尚未组装此阵列。可按原成员和 UUID 尝试组装，保持文件服务关闭。"
		return nil
	}
	p.array = a
	if a.State == "inactive" {
		p.Step = "open"
		p.Detail = "内核尚未激活此阵列。将检查已有成员和元数据，不挂载文件系统。"
		return nil
	}
	if !a.OnlineState() || a.Level != "raid"+v.Level || a.Size <= 0 || diskField(a.Device, "md/metadata_version") != "1.2" || diskField(a.Device, "md/raid_disks") != strconv.Itoa(len(v.Disks)) || !empty("/sys/class/block/"+a.Device+"/holders") {
		return errRebuild
	}
	src := "/dev/" + a.Device
	mounted, e := m.recoveryMount(v, src)
	if e != nil {
		return e
	}
	if !mounted && a.Sync == "idle" {
		if e = exclusiveMD(&a); e != nil {
			return e
		}
	}
	if id, e := m.filesystemID(ctx, src, v.format()); e != nil || id != v.FSID {
		return errFSID
	}
	if a.Sync != "idle" {
		if !slices.Contains([]string{"recover", "resync", "check", "repair"}, a.Sync) {
			return errRebuild
		}
		p.Step = "working"
		p.Detail = map[string]string{"recover": "正在重建成员", "resync": "正在同步阵列", "check": "正在核对副本或校验块", "repair": "正在修复阵列"}[a.Sync]
		mdProgress(&p.Recovery, a, diskField(a.Device, "md/sync_speed"))
		return nil
	}
	if a.Degraded != 0 {
		slots := map[string]mdSlot{}
		for _, name := range a.Disks {
			if !driveName.MatchString(name) {
				return errIdentity
			}
			base := "md/dev-" + name + "/"
			slots[name] = mdSlot{diskField(a.Device, base+"state"), diskField(a.Device, base+"slot")}
		}
		p.old, p.fault, p.members, e = failedMD(v, a, inv, slots)
		if e == nil && p.fault != "" {
			current, state := resolveMember(v.Disks[p.old], inv)
			if state != "matched" || current.Name != p.fault || !generationUnchanged([]Disk{current}) {
				return errIdentity
			}
			p.faultDisk = current
		}
		p.Step = "select"
		return e
	}
	next, e := v.nextSet()
	if e != nil || mountCandidate(next, a) != nil {
		return errRebuild
	}
	p.members, e = identify(next.Disks, a.Disks, inv)
	if e != nil || !generationUnchanged(p.members) {
		return errIdentity
	}
	if a.Mismatch != nil && *a.Mismatch > 0 {
		return fmt.Errorf("检测到 %d 个不一致扇区，已保留保护。请核实备份和故障原因", *a.Mismatch)
	}
	if v.Replacement != nil && a.Mismatch == nil {
		return errRebuild
	}
	return m.postRebuild(v, p)
}

func verificationTag(v Volume, members []Disk) string {
	boot := field("/proc/sys/kernel/random/boot_id")
	if !uuid.MatchString(boot) {
		return ""
	}
	return secure.Digest(boot + v.RegistrationID() + checkTag(v, members))
}
func (m *Machine) postRebuild(v Volume, p *repairProbe) error {
	if !generationUnchanged(p.members) || len(p.members) != len(v.Disks) || smartRisk(Volume{Disks: p.members}, m.healthReport(false)) != "" {
		return errIdentity
	}
	if v.Replacement != nil {
		tag := verificationTag(v, p.members)
		if v.Replacement.Checked == "" || tag == "" || v.Replacement.Checked != tag {
			p.Step = "verify"
			p.Detail = "成员已同步。启动一致性检查，完成前保持写保护。"
			return nil
		}
	}
	p.Step = "ready"
	p.Detail = "阵列与登记身份一致，可恢复挂载。请先确认已排除故障。"
	return nil
}

func (m *Machine) verifyReplacement(ctx context.Context, v Volume, p repairProbe) error {
	tag := verificationTag(v, p.members)
	if tag == "" || !generationUnchanged(p.members) {
		return errIdentity
	}
	if isZFS(v.Level) {
		if _, e := m.r.run(ctx, 20*time.Second, nil, zpool, "scrub", poolName(v.Name)); e != nil {
			return e
		}
	} else if _, err := m.submitMDCheck(Request{Action: "check"}, v, p.array, p.members); err != nil {
		return err
	}
	v.Replacement.Checked = tag
	return secure.Save(m.recordFile(v.Name), v)
}

// The old registration is not retired until the replacement and a completed
// scrub/check are observed together. The existing safety stop remains in
// place through the normal attach checks, even after a crash here.
func (m *Machine) finishReplacement(ctx context.Context, v Volume) (Volume, error) {
	if v.Replacement == nil {
		return v, nil
	}
	p, e := m.probeReplacement(ctx, v)
	if e != nil {
		return v, e
	}
	if p.Step != "ready" {
		return v, errRebuilding
	}
	next, e := v.nextSet()
	if e != nil {
		return v, e
	}
	if e = secure.Save(m.recordFile(v.Name), next); e != nil {
		return v, e
	}
	m.checks.Delete(v.UUID)
	return next, nil
}
