package host

// The demo implements the same typed interface with no command execution,
// no network dials and no host block devices. All changes are disposable.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/market"
)

type Demo struct {
	sftpEnabled bool
	standby     map[string]StandbyPolicy
	health      HealthReport
	market      *market.Manager
	system      appliance.Demo
	mu          sync.Mutex
	base        string
	plans       planner
	removals    removals
	disks       []Disk
	arrays      []Array
	volumes     []Volume
	units       []Service
	vms         []VM
}

func NewDemo(base string) *Demo {
	d := &Demo{health: HealthReport{Policy: defaultHealth()}, base: base, market: market.New(filepath.Join(base, ".zslmnas-apps"), true).WithVolumes(func(name string) (*os.File, error) { return openAppRoot(base, name, true) })}
	for i, name := range []string{"sda", "sdb", "sdc", "sdd", "sde", "sdf"} {
		disk := Disk{ATA: true, Rotational: true, Name: name, Model: "ZSLM Archive 4T", Bus: "sata", Size: 4000787030016, Device: fmt.Sprintf("8:%d", 16*i), Sequence: fmt.Sprint(i + 1), Serial: fmt.Sprintf("DEMO-4028-%02d", i+1), Sector: 512}
		if i < 2 {
			disk.Blocked = "已加入演示阵列"
			disk.FSType = "linux_raid_member"
		}
		d.disks = append(d.disks, disk)
	}
	d.disks = append(d.disks, Disk{Name: "nvme0n1", Model: "ZSLM System", Size: 512110190592, Serial: "DEMO-SYS", Sector: 512, Mounts: []string{"/", "/boot"}, Bus: "nvme", Device: "259:0", Blocked: "系统盘"})
	d.arrays = []Array{{Device: "md0", UUID: newID(), Level: "raid1", State: "clean", Disks: []string{"sda", "sdb"}, Size: 4000000000000, Sync: "idle"}}
	d.volumes = []Volume{{Name: "ocean", Level: "1", Disks: append([]Disk(nil), d.disks[:2]...), UUID: d.arrays[0].UUID, Stage: "ready", Mounted: true, Created: time.Now().Add(-36 * time.Hour)}}
	for _, n := range services {
		d.units = append(d.units, Service{Name: n, Description: "演示服务", Active: "active", Enabled: "enabled", Load: "loaded"})
	}
	d.units[2].Active = "inactive"
	d.units[2].Enabled = "disabled"
	d.vms = []VM{{Name: "debian-lab", CPUs: 2, Memory: 2048, Disk: 32, State: "shut off", Engine: "qemu"}}
	return d
}

func (d *Demo) Do(ctx context.Context, r Request) (Reply, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f := &Features{Single: true, ZFS: true, ZFSTools: true, ZFSModule: true, RAID: true, SMART: true, Libvirt: true}
	switch r.Op {
	case "sftp":
		switch r.Action {
		case "enable":
			d.sftpEnabled = true
		case "disable":
			d.sftpEnabled = false
		case "status":
		default:
			return Reply{}, os.ErrPermission
		}
		return Reply{SFTP: &SFTPStatus{Enabled: d.sftpEnabled, Running: d.sftpEnabled}}, nil
	case "power":
		if r.Action == "reboot" && r.Confirm == "REBOOT" || r.Action == "poweroff" && r.Confirm == "POWEROFF" {
			return Reply{}, nil
		}
		return Reply{}, os.ErrPermission
	case "market":
		if r.Market == nil {
			return Reply{}, os.ErrPermission
		}
		st, e := d.market.Do(ctx, *r.Market)
		return Reply{Market: &st}, e
	case "appliance":
		if r.System == nil {
			return Reply{}, os.ErrPermission
		}
		st, e := d.system.Do(*r.System)
		return Reply{System: &st}, e
	case "inventory", "monitor", "health", "smart-scan", "smart-settings", "disk-settings", "disk-test", "pool-maintenance":
		if r.Op == "smart-settings" {
			if r.Health == nil || !r.Health.valid() {
				return Reply{}, os.ErrInvalid
			}
			d.health.Policy = *r.Health
		}
		if d.health.Checked.IsZero() || r.Op == "smart-scan" {
			now := time.Now().UTC()
			d.health.Checked = now
			d.health.Previous = slices.Clone(d.health.Readings)
			d.health.Readings = nil
			for i, disk := range d.disks {
				temp, hours := 33+i, int64(243+i*12)
				d.health.Readings = append(d.health.Readings, Reading{Name: disk.Name, Serial: disk.Serial, At: now, Temperature: &temp, Hours: &hours, State: "ok", Detail: "模拟设备 · 健康"})
			}
		}
		reply, err := inventoryReply(slices.Clone(d.disks), slices.Clone(d.arrays), slices.Clone(d.volumes), f)
		report := d.health
		reply.Health = &report
		if err != nil {
			return Reply{}, err
		}
		reply.DiskControls = map[string]DiskControl{}
		for _, drive := range reply.Disks {
			c := DiskControl{Blocked: driveBlock(drive, reply, d.base)}
			if c.Blocked == "" {
				c.Token = driveTicket(drive)
			}
			if p, ok := d.standby[driveID(drive)]; ok {
				c.Policy = &p
				c.Status = "演示策略已应用"
			}
			reply.DiskControls[drive.Name] = c
		}
		reply.Maintenance = (&Machine{}).maintenanceList(reply)
		if r.Op == "disk-settings" || r.Op == "disk-test" {
			if _, _, e := driveArgs(r); e != nil {
				return Reply{}, e
			}
			drive, e := selectedDrive(reply, r)
			if e != nil {
				return Reply{}, e
			}
			if r.Op == "disk-test" {
				return Reply{Text: "模拟设备已通过自检"}, nil
			}
			if d.standby == nil {
				d.standby = map[string]StandbyPolicy{}
			}
			d.standby[driveID(drive)] = *r.Standby
			return Reply{}, nil
		}
		if r.Op == "pool-maintenance" {
			for _, v := range reply.Volumes {
				if v.Name == r.Name {
					if err := validateMaintenance(r, v, reply.Maintenance[v.Name]); err != nil {
						return Reply{}, err
					}
					for i := range d.arrays {
						if d.arrays[i].UUID == v.UUID {
							d.arrays[i].Mismatch = new(uint64)
						}
					}
					return Reply{}, nil
				}
			}
			return Reply{}, errPlan
		}
		return reply, nil
	case "plan":
		for _, v := range d.volumes {
			if v.Name == r.Name {
				return Reply{}, os.ErrExist
			}
		}
		p, e := d.plans.preview(r, d.disks, time.Now())
		return Reply{Plan: &p}, e
	case "commit":
		p, e := d.plans.consume(r, d.disks, time.Now())
		if e != nil {
			return Reply{}, e
		}
		if e = os.Mkdir(filepath.Join(d.base, p.Name), 0700); e != nil {
			return Reply{}, e
		}
		if e = os.Mkdir(filepath.Join(d.base, p.Name, "data"), 0700); e != nil {
			return Reply{}, e
		}
		number := 0
		for slices.ContainsFunc(d.arrays, func(a Array) bool { return a.Device == fmt.Sprintf("md%d", number) }) {
			number++
		}
		a := Array{Device: fmt.Sprintf("md%d", number), UUID: newID(), Level: "raid" + p.Level, State: "clean", Size: p.Capacity, Sync: "idle"}
		for _, disk := range p.Disks {
			a.Disks = append(a.Disks, disk.Name)
			for i, v := range d.disks {
				if v.Name == disk.Name {
					d.disks[i].Blocked = "已加入演示阵列"
					d.disks[i].FSType = "linux_raid_member"
				}
			}
		}
		vol := Volume{Name: p.Name, Level: p.Level, Stage: "ready", Disks: p.Disks, Mounted: true, UUID: a.UUID, FSID: newID(), Created: time.Now()}
		if p.Level == "single" || isZFS(p.Level) {
			if p.Level == "single" {
				vol.UUID = ""
			} else {
				vol.PoolState = "ONLINE"
			}
			for i, disk := range d.disks {
				if slices.Contains(a.Disks, disk.Name) {
					d.disks[i].FSType = "ext4"
					if isZFS(p.Level) {
						d.disks[i].FSType = "zfs_member"
					}
					d.disks[i].Blocked = "已加入存储池"
				}
			}
		} else {
			d.arrays = append(d.arrays, a)
		}
		d.volumes = append(d.volumes, vol)
		return Reply{}, nil
	case "delete-plan", "delete":
		index := slices.IndexFunc(d.volumes, func(v Volume) bool { return v.Name == r.Name })
		if index < 0 || !volumeName.MatchString(r.Name) || r.Name == "local" {
			return Reply{}, errPlan
		}
		v := d.volumes[index]
		if used, err := d.market.UsesVolume(r.Name); err != nil || used {
			return Reply{}, errors.New("请先迁出此卷上的应用数据")
		}
		dir := filepath.Join(d.base, r.Name)
		if err := emptyContents(dir); err != nil {
			return Reply{}, err
		}
		plan, err := d.removals.authorize(time.Now(), r, v, v.Disks, dir)
		if err != nil || plan != nil {
			return Reply{Plan: plan}, err
		}
		if err = os.Rename(dir, filepath.Join(d.base, ".zslmnas-retired-"+newID())); err != nil {
			return Reply{}, err
		}
		for i, disk := range d.disks {
			if slices.ContainsFunc(v.Disks, func(old Disk) bool { return overlaps(old, disk) }) {
				d.disks[i].Blocked = ""
				d.disks[i].FSType = ""
			}
		}
		d.volumes = slices.Delete(d.volumes, index, index+1)
		d.arrays = slices.DeleteFunc(d.arrays, func(a Array) bool { return a.UUID == v.UUID })
		return Reply{}, nil
	case "smart":
		for _, v := range d.disks {
			if v.Name == r.Name {
				return Reply{Text: "离线演示 · " + v.Model + "\nSerial: " + v.Serial + "\nSMART overall-health: PASSED\nTemperature: 33°C\nReallocated sectors: 0"}, nil
			}
		}
	case "services":
		return Reply{Services: slices.Clone(d.units)}, nil
	case "service", "logs":
		for i, s := range d.units {
			if s.Name != r.Name {
				continue
			}
			if r.Op == "logs" {
				return Reply{Text: "离线演示 · " + s.Name + "\n状态 " + s.Active + "\n启动策略 " + s.Enabled}, nil
			}
			switch r.Action {
			case "start", "restart":
				d.units[i].Active = "active"
			case "stop":
				d.units[i].Active = "inactive"
			case "enable", "disable":
				d.units[i].Enabled = r.Action + "d"
			default:
				return Reply{}, errors.New("无效操作")
			}
			return Reply{}, nil
		}
	case "vms":
		return Reply{VMs: slices.Clone(d.vms), Features: f}, nil
	case "vm":
		for i, v := range d.vms {
			if v.Name != r.Name {
				continue
			}
			switch r.Action {
			case "start", "reboot":
				d.vms[i].State = "running"
			case "shutdown", "destroy":
				d.vms[i].State = "shut off"
			case "eject":
				d.vms[i].ISO = false
			case "delete":
				if r.Confirm != "DELETE "+v.Name || v.State != "shut off" {
					return Reply{}, errPlan
				}
				d.vms = slices.Delete(d.vms, i, i+1)
			default:
				return Reply{}, errors.New("无效操作")
			}
			return Reply{}, nil
		}
	}
	return Reply{}, errors.New("演示模式不支持此操作")
}
func (d *Demo) Install(_ context.Context, v VM, iso io.Reader) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := validVM(v); e != nil {
		return e
	}
	for _, vm := range d.vms {
		if vm.Name == v.Name {
			return os.ErrExist
		}
	}
	temp, e := os.MkdirTemp("", "zslmnas-iso-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(temp)
	if e = saveISO(filepath.Join(temp, "boot.iso"), iso, strings.ToLower(v.SHA256), v.ISOSize); e != nil {
		return e
	}
	v.Engine = "qemu"
	v.State = "running"
	v.ISO = true
	d.vms = append(d.vms, v)
	return nil
}
func (d *Demo) Console(context.Context, string) (net.Conn, error) {
	return nil, errors.New("演示模式不连接虚拟机，仅正式安装支持控制台")
}
