package host

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Minutes is the ATA inactivity interval. Zero explicitly disables it.
// Timeout bounds the command itself, not disk I/O or the duration of a self-test.
type StandbyPolicy struct {
	Minutes int `json:"minutes"`
	Timeout int `json:"timeout"`
}
type DiskControl struct {
	Token   string         `json:"token,omitempty"`
	Blocked string         `json:"blocked,omitempty"`
	Policy  *StandbyPolicy `json:"policy,omitempty"`
	Status  string         `json:"status,omitempty"`
}

func (p StandbyPolicy) ataTimer() (int, error) {
	if p.Timeout >= 5 && p.Timeout <= 30 {
		switch {
		case p.Minutes >= 0 && p.Minutes <= 20:
			return p.Minutes * 12, nil
		case p.Minutes >= 30 && p.Minutes <= 330 && p.Minutes%30 == 0:
			return 240 + p.Minutes/30, nil
		}
	}
	return 0, errors.New("休眠间隔须为 0 至 20 分钟或 30 至 330 分钟的半小时倍数，命令超时 5 至 30 秒")
}

// Neither /dev/sdX nor a browser value is used for the persistent filename.
func driveID(d Disk) string {
	return secure.Digest(fmt.Sprintf("%q|%q|%q|%d|%d", d.Model, d.Serial, d.WWN, d.Sector, d.Size))
}
func driveTicket(d Disk) string {
	return secure.Digest(driveID(d) + "|" + d.Name + "|" + d.Device + "|" + d.Sequence)
}

func driveBlock(d Disk, inv Reply, root string) string {
	if inv.Features == nil || !inv.Features.SMART {
		return "未安装 smartmontools"
	}
	if !d.ATA || !d.Rotational || d.Serial == "" || !strings.HasPrefix(d.Name, "sd") || d.Bus != "sata" && d.Bus != "ata" {
		return "仅限直连、可写且具有序列号的 ATA 机械盘"
	}
	if _, state := resolveMember(d, inv.Disks); state != "matched" {
		return "磁盘身份无法唯一确认"
	}
	if inv.Health == nil || smartRisk(Volume{Disks: []Disk{d}}, *inv.Health) != "" {
		return "健康状态待复查"
	}
	var owner *Volume
	for i, v := range inv.Volumes {
		if !slices.ContainsFunc(v.Disks, func(old Disk) bool { return overlaps(old, d) }) {
			continue
		}
		if owner != nil {
			return "磁盘存在多个归属"
		}
		owner = &inv.Volumes[i]
	}
	if owner == nil {
		if len(d.Mounts) > 0 || d.Blocked != "" || d.FSType != "" {
			return "系统盘、非托管磁盘或使用状态不明"
		}
		return ""
	}
	v := *owner
	if !volumeName.MatchString(v.Name) || v.Name == "local" || !v.Mounted || v.Stage != "ready" || v.Protection != "" || v.IdentityIssue != "" || smartRisk(v, *inv.Health) != "" {
		return "所属存储池未正常挂载或受保护"
	}
	if isZFS(v.Level) {
		return "ZFS 成员由存储池管理"
	}
	for _, pt := range d.Mounts {
		if pt != filepath.Join(root, v.Name) {
			return "存在其他挂载或交换空间"
		}
	}
	if v.Level == "single" {
		if len(v.Disks) != 1 || d.FSType != v.format() {
			return "非托管单盘"
		}
		if _, state := resolveMember(v.Disks[0], inv.Disks); state != "matched" {
			return "单盘身份不符"
		}
	} else {
		a, e := findArray(v, inv.Arrays)
		if e != nil || a.Sync != "idle" || !a.WritableState() || d.FSType != "linux_raid_member" || arrayRisk(v, inv.Arrays, inv.Disks) != "" {
			return "阵列同步中、降级或身份不符"
		}
	}
	return ""
}

func (m *Machine) policyPath(d Disk) string {
	return filepath.Join(m.db, "standby-"+driveID(d)+".json")
}
func (m *Machine) readStandby(d Disk) (*StandbyPolicy, error) {
	var p StandbyPolicy
	file := m.policyPath(d)
	st, e := os.Lstat(file)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Size() > 1024 {
		return nil, os.ErrInvalid
	}
	if e = secure.Load(file, &p); e != nil {
		return nil, e
	}
	if _, e = p.ataTimer(); e != nil {
		return nil, e
	}
	return &p, nil
}
func (m *Machine) diskControls(inv Reply) map[string]DiskControl {
	controls := make(map[string]DiskControl, len(inv.Disks))
	for _, d := range inv.Disks {
		c := DiskControl{Blocked: driveBlock(d, inv, m.volumes)}
		if c.Blocked == "" {
			c.Token = driveTicket(d)
		}
		if d.Serial != "" {
			p, e := m.readStandby(d)
			c.Policy = p
			if result, ok := m.driveResults.Load(driveTicket(d)); ok {
				c.Status = result.(string)
			} else if p != nil {
				c.Status = "本次启动尚未应用"
			}
			if e != nil {
				c.Status = "策略无法读取，已跳过自动设置"
			}
		}
		controls[d.Name] = c
	}
	return controls
}

func driveArgs(req Request) ([]string, time.Duration, error) {
	if req.Op == "disk-settings" && req.Action == "" && req.Standby != nil {
		n, e := req.Standby.ataTimer()
		if e != nil {
			return nil, 0, e
		}
		return []string{"--set=standby," + strconv.Itoa(n)}, time.Duration(req.Standby.Timeout) * time.Second, nil
	}
	if req.Op == "disk-test" && req.Standby == nil && (req.Action == "short" || req.Action == "long") {
		return []string{"--test=" + req.Action}, 20 * time.Second, nil
	}
	return nil, 0, os.ErrInvalid
}

func selectedDrive(inv Reply, req Request) (Disk, error) {
	for _, d := range inv.Disks {
		c, ok := inv.DiskControls[d.Name]
		if d.Name == req.Name && ok && c.Blocked == "" && secure.Same(c.Token, req.Token) && secure.Same(driveTicket(d), c.Token) {
			return d, nil
		}
	}
	return Disk{}, errors.New("磁盘状态或身份变化，请刷新后核对")
}

func (m *Machine) diskAction(ctx context.Context, req Request) (Reply, error) {
	if _, _, e := driveArgs(req); e != nil {
		return Reply{}, e
	}
	inv, e := m.Do(ctx, Request{Op: "inventory"})
	if e != nil {
		return Reply{}, e
	}
	d, e := selectedDrive(inv, req)
	if e != nil {
		return Reply{}, e
	}
	return m.applyDrive(ctx, d, inv, req, true)
}

func (m *Machine) applyDrive(ctx context.Context, d Disk, inv Reply, req Request, save bool) (Reply, error) {
	args, timeout, e := driveArgs(req)
	if e != nil || driveBlock(d, inv, m.volumes) != "" || driveTicket(d) != req.Token || req.Name != d.Name {
		return Reply{}, errPlan
	}
	// The same hardware may have become the boot drive since a previous install.
	// Validate actual mount sources as well as the persisted array membership.
	for _, v := range inv.Volumes {
		if !slices.ContainsFunc(v.Disks, func(old Disk) bool { return overlaps(old, d) }) {
			continue
		}
		dev := "/dev/" + d.Name
		if v.Level != "single" {
			a, err := findArray(v, readArrays())
			if err != nil || a.Sync != "idle" || !a.WritableState() || arrayRisk(v, []Array{a}, inv.Disks) != "" {
				return Reply{}, errIdentity
			}
			dev = "/dev/" + a.Device
		}
		if !mountSource(filepath.Join(m.volumes, v.Name), v.format(), dev, false) {
			return Reply{}, errIdentity
		}
	}
	if d.FSType == "" {
		if !empty("/sys/class/block/" + d.Name + "/holders") {
			return Reply{}, errIdentity
		}
		if e := noSignatures(ctx, m.r, "/dev/"+d.Name); e != nil {
			return Reply{}, e
		}
	}
	f, e := openDrive(d, syscall.O_NONBLOCK)
	if e != nil {
		return Reply{}, e
	}
	defer f.Close()
	b, e := m.r.run(ctx, timeout, nil, smartctl, append(args, "/dev/"+d.Name)...)
	if e != nil || !generationUnchanged([]Disk{d}) {
		if req.Op == "disk-settings" {
			m.driveResults.Store(req.Token, "上次设置失败，设备状态未知")
		}
		return Reply{}, errors.New("硬盘拒绝命令、超时或身份变化，请检查设备支持和 SMART 报告")
	}
	if req.Op == "disk-settings" {
		if save {
			if e := secure.Save(m.policyPath(d), *req.Standby); e != nil {
				m.driveResults.Store(req.Token, "命令已发送，保存失败")
				return Reply{}, errors.New("命令已发送，但无法保存策略，请检查系统盘")
			}
		}
		m.driveResults.Store(req.Token, "命令已接受，实际休眠取决于固件和磁盘访问")
	}
	return Reply{Text: string(b)}, nil
}

// Run off the control server's startup path. No policy means no active probe.
func (m *Machine) restoreStandby(ctx context.Context) {
	policies, _ := filepath.Glob(filepath.Join(m.db, "standby-*.json"))
	if len(policies) == 0 || !available(smartctl) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	start, e := diskInventory(ctx, m.r, true)
	if e != nil {
		return
	}
	for _, old := range start {
		if ctx.Err() != nil {
			return
		}
		if p, e := m.readStandby(old); e != nil || p == nil {
			continue
		}
		if err := m.restoreDrive(ctx, old); err != nil {
			log.Printf("standby %s skipped: %v", old.Name, err)
		}
	}
}
func (m *Machine) restoreDrive(ctx context.Context, old Disk) error {
	if e := m.storageOps.enter(ctx); e != nil {
		return e
	}
	defer m.storageOps.leave()
	if !m.health.scan.TryLock() {
		return errStorageBusy
	}
	defer m.health.scan.Unlock()
	p, err := m.readStandby(old)
	if err != nil || p == nil {
		return err
	}
	req := Request{Op: "disk-settings", Name: old.Name, Token: driveTicket(old), Standby: p}
	inv, err := m.Do(ctx, Request{Op: "inventory"})
	if err != nil {
		return err
	}
	d, err := selectedDrive(inv, req)
	if err != nil {
		return err
	}
	_, err = m.applyDrive(ctx, d, inv, req, false)
	return err
}
