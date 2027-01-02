package host

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type protection struct {
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

func (m *Machine) guardFile(name string) string {
	return filepath.Join(m.db, "protected-"+name+".json")
}
func (m *Machine) protected(name string) string {
	var p protection
	err := secure.Load(m.guardFile(name), &p)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil || p.Reason == "" {
		return "保护记录异常，请在本机核对"
	}
	return p.Reason
}
func smartRisk(v Volume, rep HealthReport) string {
	for _, old := range v.Disks {
		for _, missing := range rep.Absent {
			if overlaps(old, Disk{Serial: missing.Serial, WWN: missing.WWN}) {
				return "SMART 故障盘已离线，请重新接入并扫描复查"
			}
		}
		for _, r := range rep.Readings {
			if (r.State == "failed" || r.Unresolved) && overlaps(old, Disk{Serial: r.Serial, WWN: r.WWN}) {
				return "SMART 报告成员磁盘存在严重故障"
			}
		}
	}
	return ""
}

func findArray(v Volume, arrays []Array) (Array, error) {
	var a Array
	for _, cur := range arrays {
		if v.UUID != "" && cur.UUID == v.UUID {
			if a.UUID != "" {
				return Array{}, errIdentity
			}
			a = cur
		}
	}
	if !mdName.MatchString(a.Device) || !uuid.MatchString(v.UUID) || a.UUID == "" {
		return Array{}, errIdentity
	}
	return a, nil
}
func arrayRisk(v Volume, arrays []Array, disks []Disk) string {
	a, e := findArray(v, arrays)
	if e != nil {
		return "阵列已消失或 UUID 冲突"
	}
	if a.Degraded > 0 {
		return fmt.Sprintf("RAID 已降级，%d 块成员异常", a.Degraded)
	}
	if a.Degraded < 0 || a.Level != "raid"+v.Level || len(a.Disks) != len(v.Disks) || a.Size <= 0 || !a.OnlineState() {
		return "阵列状态或成员数量异常"
	}
	if disks != nil {
		if _, e := identify(v.Disks, a.Disks, disks); e != nil {
			return "阵列物理成员身份不匹配"
		}
	}
	return ""
}

// A short write-pending transition can occur even on an intact array.
// Degradation or a changed member must override this grace period immediately.
func (m *Machine) liveArrayRisk(v Volume, arrays []Array, disks []Disk, now time.Time) string {
	reason := arrayRisk(v, arrays, disks)
	a, err := findArray(v, arrays)
	if reason != "" || err != nil || a.State != "write-pending" {
		delete(m.pendingWrites, v.UUID)
		return reason
	}
	if m.pendingWrites == nil {
		m.pendingWrites = make(map[string]time.Time)
	}
	if since, ok := m.pendingWrites[v.UUID]; !ok {
		m.pendingWrites[v.UUID] = now
	} else if now.Sub(since) >= time.Minute {
		delete(m.pendingWrites, v.UUID)
		return "阵列持续等待写入，请检查元数据与磁盘状态"
	}
	return ""
}

func (m *Machine) protect(ctx context.Context, v Volume, reason string) {
	dir := filepath.Join(m.volumes, v.Name)
	if err := m.registry.Revoke(v.Name); err != nil {
		log.Printf("撤销卷 %s 发布失败: %v", v.Name, err)
	}
	m.withdrawExports(ctx, v.Name)
	m.stopTaskOnPool(ctx, v.Name)
	if err := secure.Save(m.guardFile(v.Name), protection{reason, time.Now().UTC()}); err != nil {
		log.Printf("记录保护 %s 失败: %v", v.Name, err)
	}
	log.Printf("volume %s protected: %s", v.Name, reason)
	stopCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	if err := m.guardDocker(stopCtx, v.Name); err != nil {
		log.Printf("卷 %s 关联容器未确认停止，请立即检查 Docker: %v", v.Name, err)
	}
	cancel()
	// Registry revocation is the primary gate. Remount only a matching
	// filesystem; never operate on an unrelated mount that replaced it.
	if !v.Mounted {
		return
	}
	if isZFS(v.Level) {
		pool, err := m.readGUID(ctx, zpool, poolName(v.Name))
		if err != nil || pool != v.UUID || !mountSource(dir, "zfs", poolName(v.Name), false) {
			return
		}
	} else {
		raw, e := os.ReadFile("/proc/self/mountinfo")
		if e != nil {
			return
		}
		same := false
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			i := slices.Index(f, "-")
			if i < 6 || len(f) <= i+2 || f[4] != dir || f[i+1] != v.format() {
				continue
			}
			name := strings.TrimPrefix(f[i+2], "/dev/")
			if !driveName.MatchString(name) && !mdName.MatchString(name) && !dataPartName.MatchString(name) {
				continue
			}
			id, err := m.filesystemID(ctx, "/dev/"+name, v.format())
			same = err == nil && id == v.FSID
		}
		if !same {
			return
		}
	}
	if _, err := m.r.run(ctx, 20*time.Second, nil, mount, "-i", "-o", "remount,ro,nodev,nosuid,noexec", dir); err != nil {
		log.Printf("卷 %s 已撤出文件服务，内核只读重挂载未完成：%v", v.Name, err)
	}
}

func (m *Machine) inspectStorage(ctx context.Context) {
	if !m.storageOps.inspect() {
		return
	}
	defer m.storageOps.inspected()
	vs, err := m.records()
	if err != nil || !slices.ContainsFunc(vs, func(v Volume) bool {
		return v.Protection == "" && (v.Stage == "syncing" || v.Stage == "ready")
	}) {
		return
	}
	arrays := readArrays()
	report := m.healthReport(false)
	disks, e := diskInventory(ctx, m.r, true)
	if e != nil {
		disks = nil
	}
	for _, v := range vs {
		if v.Protection != "" {
			continue
		}
		reason := smartRisk(v, report)
		if v.Stage == "syncing" {
			a, err := findArray(v, arrays)
			if reason == "" && err == nil && mountCandidate(v, a) == nil {
				// attach rechecks hardware, UUIDs, mountpoint and filesystem.
				if err := m.attach(ctx, v); err != nil && ctx.Err() == nil {
					m.identityIssues.Store(v.Name, "首次挂载未通过，请核对成员身份、文件系统和挂载点")
				}
			}
			continue
		}
		if v.Stage != "ready" {
			continue
		}
		if !v.Mounted {
			// A missing mount, e.g. ext4 remounted itself read-only after
			// I/O errors, can still have a valid device/inode marker. Drop
			// that marker even when the mount no longer passes mountInfo.
			if m.registry.HasMarker(v.Name) && ctx.Err() == nil {
				m.protect(ctx, v, "已发布卷的挂载状态或目录身份发生变化")
			}
			continue
		}
		switch {
		case reason != "":
		case v.Level == "single" || isZFS(v.Level):
			if disks == nil {
				continue
			}
			members, states := resolveMembers(v.Disks, disks)
			for _, st := range states {
				if st.State != "matched" {
					reason = "存储池成员已消失或身份发生改变"
					break
				}
			}
			if reason == "" && isZFS(v.Level) {
				state, e := m.zfsCheck(ctx, v, members)
				m.poolStates.Store(v.Name, state)
				if e != nil {
					reason = "ZFS 状态异常或降级，请检查池与成员身份"
				}
			} else if reason == "" {
				dev, _ := mountInfo(filepath.Join(m.volumes, v.Name))
				if len(members) != 1 || members[0].Device != dev {
					reason = "单盘设备已更换或不可用"
				}
			}
		default:
			reason = m.liveArrayRisk(v, arrays, disks, time.Now())
		}
		if reason != "" && ctx.Err() == nil {
			m.protect(ctx, v, reason)
		}
	}
}
func (m *Machine) watchStorage(ctx context.Context) {
	// Start protection before any firmware command. The scan and a
	// standby command share a lock, so defer automatic SMART collection
	// until policies are applied. Keep inspecting between drive commands.
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	m.inspectStorage(ctx)
	applied := make(chan struct{})
	go func(ready chan struct{}) { defer close(ready); m.restoreStandby(ctx) }(applied)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-applied:
			applied = nil
		case <-tick.C:
			m.inspectStorage(ctx)
		}
		if applied == nil && available(smartctl) {
			_ = m.beginHealth(ctx, false)
		}
	}
}

// Automatic restart never clears a recorded safety stop. A manual recovery
// rechecks hardware, filesystem, health, and remount flags before re-publishing.
func (m *Machine) resumeVolume(ctx context.Context, v Volume) error {
	if (v.Stage != "ready" && v.Stage != "offline") || v.Name == "local" || !volumeName.MatchString(v.Name) {
		return errPlan
	}
	reason := m.protected(v.Name)
	if reason == "" || strings.HasPrefix(reason, "保护记录异常") {
		return errPlan
	}
	if err := m.fsAllowed(ctx, v, true); err != nil {
		return err
	}
	v, err := m.finishReplacement(ctx, v)
	if err != nil {
		return err
	}
	members, err := m.resolve(ctx, v)
	if err != nil {
		return err
	}
	if smartRisk(v, m.healthReport(false)) != "" {
		return errors.New("请处理 SMART 故障后重新扫描，再尝试解除保护")
	}
	if strings.HasPrefix(reason, "SMART") {
		for _, d := range members {
			r := m.sample(ctx, d, HealthPolicy{Temperature: 95, Wake: true})
			if r.State != "ok" {
				return errors.New("需要所有成员通过一次新的 SMART 健康检查")
			}
		}
	}
	dir := filepath.Join(m.volumes, v.Name)
	kind := v.format()
	source := ""
	if isZFS(v.Level) {
		kind = "zfs"
		source = poolName(v.Name)
		if _, mounted := mountInfo(dir); mounted {
			if _, err = m.zfsCheck(ctx, v, members); err != nil {
				return err
			}
		}
	} else {
		if v.Level == "single" {
			if len(members) != 1 {
				return errIdentity
			}
			source = "/dev/" + members[0].Name
		} else {
			a, e := findArray(v, readArrays())
			if e != nil || mountCandidate(v, a) != nil || a.Degraded != 0 || a.Sync != "idle" {
				return errors.New("阵列必须恢复健康并完成同步")
			}
			if _, e = identify(v.Disks, a.Disks, members); e != nil {
				return e
			}
			source = "/dev/" + a.Device
		}
		fsid, e := m.filesystemID(ctx, source, v.format())
		if e != nil || fsid != v.FSID {
			return errFSID
		}
	}
	if !generationUnchanged(members) {
		return errIdentity
	}
	if _, mounted := mountInfo(dir); mounted {
		if mountSource(dir, kind, source, true) {
			if _, err = m.r.run(ctx, 20*time.Second, nil, mount, "-i", "-o", "remount,rw,nodev,nosuid,noexec", dir); err != nil {
				return err
			}
		} else if !mountSource(dir, kind, source, false) {
			return errIdentity
		}
	}
	if err = m.attach(ctx, v); err != nil {
		return err
	}
	if err = os.Remove(m.guardFile(v.Name)); err != nil {
		_ = m.registry.Revoke(v.Name)
		return err
	}
	return nil
}
