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
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

type Demo struct {
	appDefault     placement
	docker         map[string]*docker.Demo
	dockerActive   string
	swapStatus     SwapStatus
	ups            *UPSStatus
	linkDemo       *Interfaces
	firewallPolicy FirewallPolicy
	firewallTrial  *FirewallTrial
	customNets     map[string]VMNetwork
	vmNet          VMNetwork
	exports        map[string]bool
	sftpEnabled    bool
	standby        map[string]StandbyPolicy
	health         HealthReport
	system         appliance.Demo
	mu             sync.Mutex
	base           string
	plans          planner
	removals       removals
	disks          []Disk
	arrays         []Array
	volumes        []Volume
	units          []Service
	vms            []VM
}

func NewDemo(base string) *Demo {
	d := &Demo{health: HealthReport{Policy: defaultHealth()}, base: base}
	for i, name := range []string{"sda", "sdb", "sdc", "sdd", "sde", "sdf"} {
		disk := Disk{ATA: true, Rotational: true, Name: name, Model: "ZSLM Archive 4T", Bus: "sata", Size: 4000787030016, Device: fmt.Sprintf("8:%d", 16*i), Sequence: fmt.Sprint(i + 1), Serial: fmt.Sprintf("DEMO-4028-%02d", i+1), Sector: 512}
		if i < 2 {
			disk.reclaimKind = "whole"
			disk.Blocked = "已加入演示阵列"
			disk.FSType = "linux_raid_member"
		}
		d.disks = append(d.disks, disk)
	}
	d.disks = append(d.disks, Disk{Name: "nvme0n1", Model: "ZSLM System", Size: 512110190592, Serial: "DEMO-SYS", Sector: 512, Mounts: []string{"/", "/boot"}, Bus: "nvme", Device: "259:0", Blocked: "系统盘"})
	d.arrays = []Array{{Device: "md0", UUID: newID(), Level: "raid1", State: "clean", Disks: []string{"sda", "sdb"}, Size: 4000000000000, Sync: "idle"}}
	d.volumes = []Volume{{Name: "ocean", DisplayName: "海洋存储", Level: "1", Disks: append([]Disk(nil), d.disks[:2]...), UUID: d.arrays[0].UUID, Stage: "ready", Mounted: true, Created: time.Now().Add(-36 * time.Hour)}}
	other := Disk{Name: "sdg", Size: 512110190592, Model: "ZSLM Data", Serial: "DEMO-PEARL", Device: "8:96", Sequence: "8", Sector: 512, Blocked: "已加入存储池", FSType: "ext4", Bus: "sata", Mounts: []string{"/srv/zslm-nas/pearl"}}
	d.disks = append(d.disks, other)
	d.volumes = append(d.volumes, Volume{Name: "pearl", Level: "single", Disks: []Disk{other}, Stage: "ready", Mounted: true, Active: true, FSID: newID(), Created: time.Now().Add(-20 * time.Hour)})
	for _, n := range services {
		d.units = append(d.units, Service{Name: n, Description: "演示服务", Active: "active", Enabled: "enabled", Load: "loaded"})
	}
	d.dockerActive = "ocean"
	d.docker = map[string]*docker.Demo{"ocean": {}}
	d.appDefault.Default = shop.Location{Pool: "ocean", Registration: d.volumes[0].RegistrationID()}
	d.units[2].Active = "inactive"
	d.units[2].Enabled = "disabled"
	guest, _, _ := (VM{Engine: "qemu", State: "shut off"}).configure(VM{Name: "debian-lab", CPUs: 2, Memory: 2048, Disks: []VMDisk{{Size: 32, Pool: "ocean"}}, Tablet: true}, true)
	d.customNets = map[string]VMNetwork{}
	d.vmNet = VMNetwork{Name: "default", Mode: "nat", Gateway: "192.168.122.1", Start: "192.168.122.2", End: "192.168.122.254", UUID: newID(), Bridge: "virbr0", Subnet: "192.168.122.0/24", Token: newID()}
	d.vms = []VM{guest}
	return d
}

func (d *Demo) Do(ctx context.Context, r Request) (Reply, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if slices.Contains([]string{"unmount", "unmount-check", "reclaim", "reclaim-plan", "delete", "delete-plan", "destroy", "destroy-plan"}, r.Op) {
		for _, v := range d.vms {
			if (r.Op == "unmount" || r.Op == "unmount-check") && v.State == "shut off" {
				continue
			}
			if e := guestUses(v, r.Name); e != nil {
				return Reply{}, e
			}
		}
	}
	f := &Features{XFS: true, Passt: true, DHCP: true, Single: true, ZFS: true, ZFSTools: true, ZFSModule: true, RAID: true, SMART: true, Libvirt: true, UEFI: true}
	switch r.Op {
	case "exports":
		if !model.NativeShare(r.Name) {
			return Reply{}, os.ErrPermission
		}
		if d.exports == nil {
			d.exports = map[string]bool{}
		}
		switch r.Action {
		case "password":
			if r.Name == "ftp" {
				return Reply{Text: "$6$" + secure.Random(8) + "$" + secure.Random(43)}, nil
			}
			if r.Name != "smb" {
				return Reply{}, os.ErrPermission
			}
			return Reply{Text: secure.Random(16)}, nil
		case "status":
		case "stop":
			d.exports[r.Name] = false
		case "apply":
			if e := model.ValidateShares(r.Exports); e != nil {
				return Reply{}, e
			}
			d.exports[r.Name] = len(r.Exports) > 0
		default:
			return Reply{}, os.ErrPermission
		}
		return Reply{Export: &ExportStatus{Installed: true, Running: d.exports[r.Name]}}, nil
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
		reply.Space = demoSpace()
		placement := appChoice(d.appDefault, d.volumes)
		for _, v := range d.volumes {
			if d.docker[v.Name] != nil {
				name := "Docker · 已停用"
				if d.dockerActive == v.Name {
					name = "Docker · 当前库"
				}
				placement.Bindings = append(placement.Bindings, AppBinding{ID: name, Pool: v.Name, Directory: "system/docker", Available: v.Mounted})
			}
		}
		if r.Name == "bindings" {
			for _, v := range d.vms {
				placement.addVM(v, d.volumes, true)
			}
		}
		reply.AppStorage = &placement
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
	case "app-storage":
		choice, e := chooseLocation(d.appDefault, d.volumes, r)
		if e == nil {
			d.appDefault = choice
		}
		return Reply{}, e
	case "pool-label":
		i, e := checkPoolLabel(d.volumes, r)
		if e == nil {
			d.volumes[i].DisplayName = r.DisplayName
		}
		return Reply{}, e
	case "plan":
		for _, v := range d.volumes {
			if v.Name == r.Name {
				return Reply{}, os.ErrExist
			}
		}
		p, e := d.plans.preview(r, d.disks, time.Now())
		if e == nil {
			e = distinctPoolLabel(d.volumes, p.Name, p.DisplayName, false)
		}
		return Reply{Plan: &p}, e
	case "commit":
		p, e := d.plans.consume(r, d.disks, time.Now())
		if e != nil {
			return Reply{}, e
		}
		if e = distinctPoolLabel(d.volumes, p.Name, p.DisplayName, false); e != nil {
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
		vol := Volume{Filesystem: p.Filesystem, Name: p.Name, DisplayName: p.DisplayName, Level: p.Level, Stage: "ready", Disks: p.Disks, Mounted: true, UUID: a.UUID, FSID: newID(), Created: time.Now()}
		if p.Level == "single" || isZFS(p.Level) {
			if p.Level == "single" {
				vol.UUID = ""
			} else {
				vol.PoolState = "ONLINE"
			}
			for i, disk := range d.disks {
				if slices.Contains(a.Disks, disk.Name) {
					d.disks[i].FSType = p.Filesystem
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
	case "discover":
		return Reply{}, nil
	case "mount", "unmount", "unmount-check":
		i := slices.IndexFunc(d.volumes, func(v Volume) bool { return v.Name == r.Name })
		if i < 0 || !volumeName.MatchString(r.Name) || r.Name == "local" {
			return Reply{}, errPlan
		}
		v := &d.volumes[i]
		p := filepath.Join(d.base, r.Name)
		alt := filepath.Join(d.base, ".zslmnas-offline-"+r.Name)
		if r.Op == "unmount-check" && v.Mounted {
			return Reply{Text: checkTag(*v, v.Disks)}, nil
		}
		if r.Op == "unmount" && r.Token != "" && r.Token != checkTag(*v, v.Disks) {
			return Reply{}, errPlan
		}
		if r.Op == "unmount" && v.Mounted {
			if err := os.Rename(p, alt); err != nil {
				return Reply{}, err
			}
			v.Mounted, v.Stage = false, "offline"
		} else if r.Op == "mount" && !v.Mounted && v.Stage == "offline" {
			if err := os.Rename(alt, p); err != nil {
				return Reply{}, err
			}
			v.Mounted, v.Stage = true, "ready"
		} else {
			return Reply{}, errPlan
		}
		return Reply{}, nil
	case "reclaim-plan", "reclaim":
		for i := range d.disks {
			disk := &d.disks[i]
			if disk.Name == "nvme0n1" {
				continue
			}
			disk.reclaimKind = "whole"
			for _, a := range d.arrays {
				if slices.Contains(a.Disks, disk.Name) {
					disk.reclaimKind = a.Device
				}
			}
		}
		v, ds, _, e := reclaimSet(r, d.volumes, d.disks, d.arrays)
		if e != nil {
			return Reply{}, e
		}
		plan, e := d.removals.authorize(time.Now(), r, v, ds, "demo")
		if e != nil || plan != nil {
			return Reply{Plan: plan}, e
		}
		if r.Name != "" {
			if err := os.Rename(filepath.Join(d.base, ".zslmnas-offline-"+r.Name), filepath.Join(d.base, ".zslmnas-retired-"+newID())); err != nil {
				return Reply{}, err
			}
			d.volumes = slices.DeleteFunc(d.volumes, func(vol Volume) bool { return vol.Name == v.Name })
			d.arrays = slices.DeleteFunc(d.arrays, func(a Array) bool { return a.UUID == v.UUID })
		}
		for i, disk := range d.disks {
			if slices.Contains(r.Disks, disk.Name) {
				d.disks[i].Blocked = ""
				d.disks[i].FSType = ""
				d.disks[i].Reusable = true
				d.disks[i].reclaimKind = "whole"
			}
		}
		return Reply{}, nil
	case "delete-plan", "delete", "destroy-plan", "destroy":
		index := slices.IndexFunc(d.volumes, func(v Volume) bool { return v.Name == r.Name })
		if index < 0 || !volumeName.MatchString(r.Name) || r.Name == "local" {
			return Reply{}, errPlan
		}
		v := d.volumes[index]
		dir := filepath.Join(d.base, r.Name)
		if err := emptyContents(dir); err != nil && r.Op != "destroy" && r.Op != "destroy-plan" {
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
		if r.Op == "logs" && (slices.Contains(logUnits, r.Name) || r.Name == "kernel") {
			return Reply{Text: "离线演示 · " + r.Name + " · 暂无真实服务日志"}, nil
		}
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
	case "ups":
		return d.demoUPS(r)
	case "interfaces":
		return d.demoInterfaces(r)
	case "docker":
		var opts docker.Request
		if r.Docker != nil {
			opts = *r.Docker
		}
		var names []string
		for _, v := range d.volumes {
			if v.Mounted {
				names = append(names, v.Name)
			}
		}
		st, e := d.demoDocker(r, opts, names)
		var space *appliance.SystemSpace
		if st.Storage != nil && st.Storage.Ready {
			total, percent := int64(4000787030016), int64(42)
			if st.Storage.Pool == "pearl" {
				total, percent = 512110190592, 17
			}
			if st.Storage.Pool == "ocean" || st.Storage.Pool == "pearl" {
				used := total * percent / 100
				space = &appliance.SystemSpace{Total: total, Used: used, Free: total - used, Reserved: 1 << 30, Available: total - used - 1<<30}
			}
		}
		if st.Storage != nil {
			st.Storage.Space = space
		}
		return Reply{Docker: &st}, e
	case "swap":
		return d.swap(r)
	case "firewall":
		if d.firewallPolicy.Default == "" {
			d.firewallPolicy.Default = "drop"
		}
		if t := d.firewallTrial; t != nil && time.Now().After(t.Until) {
			d.firewallPolicy = t.Previous
			d.firewallTrial = nil
		}
		if r.Action == "keep" || r.Action == "restore" {
			if d.firewallTrial == nil || r.Token != d.firewallTrial.ID {
				return Reply{}, errPlan
			}
			if r.Action == "restore" {
				d.firewallPolicy = d.firewallTrial.Previous
			}
			d.firewallTrial = nil
		} else if r.Action == "save" {
			if d.firewallTrial != nil || r.Firewall == nil || r.Token != revisionOf(d.firewallPolicy) {
				return Reply{}, errPlan
			}
			if _, err := r.Firewall.batch([]int{443}); err != nil {
				return Reply{}, err
			}
			if r.Firewall.Enabled || d.firewallPolicy.Enabled {
				d.firewallTrial = &FirewallTrial{ID: secure.Random(16), Previous: d.firewallPolicy, Until: time.Now().Add(120 * time.Second)}
			}
			d.firewallPolicy = *r.Firewall
			d.firewallPolicy.Rules = slices.Clone(r.Firewall.Rules)
		} else if r.Action != "" && r.Action != "sync" {
			return Reply{}, os.ErrInvalid
		}
		return Reply{Firewall: &FirewallStatus{FirewallPolicy: d.firewallPolicy, Trial: d.firewallTrial, Available: true, Protected: []int{22, 80, 443}, Active: d.firewallPolicy.Enabled, Token: revisionOf(d.firewallPolicy)}}, nil
	case "vm-networks":
		return Reply{VMNets: d.demoNetworks()}, nil
	case "vm-network":
		return d.demoNetwork(r)
	case "vms":
		return Reply{VMs: slices.Clone(d.vms), Features: f}, nil
	case "vm":
		for i, v := range d.vms {
			if v.Name != r.Name {
				continue
			}
			if r.Action != "configure" && (r.Token != v.UUID || r.Revision != v.Revision) {
				return Reply{}, errPlan
			}
			switch r.Action {
			case "start", "reboot":
				if err := d.demoStorage(v); err != nil {
					return Reply{}, err
				}
				d.vms[i].State = "running"
			case "shutdown", "destroy":
				d.vms[i].State = "shut off"
			case "configure":
				if r.Hardware == nil || v.State != "shut off" {
					return Reply{}, errPlan
				}
				next, _, e := v.configure(*r.Hardware, false)
				if e != nil {
					return Reply{}, e
				}
				if e = d.demoStorage(next); e != nil {
					return Reply{}, e
				}
				d.vms[i] = next
			case "delete-disk":
				if v.State != "shut off" {
					return Reply{}, errPlan
				}
				next, _, e := v.dropDisk(r)
				if e != nil {
					return Reply{}, e
				}
				d.vms[i] = next
			case "eject":
				d.vms[i].Revision++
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
func (d *Demo) demoDocker(r Request, opts docker.Request, names []string) (docker.Status, error) {
	loc := d.appDefault.target(scopeDocker)
	state := func() docker.Storage {
		s := docker.Storage{Pool: d.dockerActive, Target: loc.Pool, Ready: d.dockerActive != "" && slices.Contains(names, d.dockerActive), Driver: "overlay2"}
		for k := range d.docker {
			s.Libraries = append(s.Libraries, k)
		}
		slices.Sort(s.Libraries)
		s.Token = secure.Digest(appChoice(d.appDefault, d.volumes).Token + "/" + s.Pool + "/" + fmt.Sprint(s.Libraries))
		return s
	}
	s := state()
	if slices.Contains([]string{"library-on", "library-off", "library-release"}, r.Action) {
		if r.Token != s.Token {
			return docker.Status{}, docker.ErrChanged
		}
		if r.Action == "library-on" {
			if r.Name != s.Target || s.Pool != "" || !locationReady(loc, d.volumes) {
				return docker.Status{}, errAppLocation
			}
			if d.docker[loc.Pool] == nil {
				d.docker[loc.Pool] = docker.NewEmptyDemo()
			}
			d.dockerActive = loc.Pool
		} else {
			if s.Pool == "" || r.Name != s.Pool {
				return docker.Status{}, docker.ErrChanged
			}
			view, _ := d.docker[s.Pool].Do("", "", docker.Request{}, names)
			for _, c := range view.Containers {
				if c.State == "running" || c.State == "paused" {
					return docker.Status{}, errDockerBusy
				}
			}
			if r.Action == "library-release" {
				if r.Confirm != "RELEASE "+s.Pool || len(view.Volumes)+len(view.Containers)+len(view.Images) > 0 {
					return docker.Status{}, errDockerBusy
				}
				delete(d.docker, s.Pool)
			}
			d.dockerActive = ""
		}
		s = state()
		r.Action = ""
	}
	if !s.Ready {
		if r.Action != "" {
			return docker.Status{}, errAppLocation
		}
		return docker.Status{Installed: true, Fetch: true, Storage: &s, Pools: names}, nil
	}
	st, e := d.docker[s.Pool].Do(r.Action, r.Token, opts, names)
	st.Storage = &s
	return st, e
}
func (d *Demo) demoStorage(v VM) error {
	if v.Network {
		list := d.demoNetworks()
		for _, a := range v.adapters() {
			switch a.Source {
			case "passt":
				if err := checkPortBindings(v, list.Addresses, 443, d.vms); err != nil {
					return err
				}
			case "bridge:br0":
			default:
				if !slices.ContainsFunc(list.Items, func(n VMNetwork) bool { return n.Name == a.networkName() && n.Active }) {
					return errors.New("请先启动虚拟网络")
				}
			}
		}
	}
	for _, disk := range v.Disks {
		if !slices.ContainsFunc(d.volumes, func(p Volume) bool { return p.Mounted && p.Name == disk.Pool }) {
			return errors.New("目标池未挂载")
		}
	}
	return nil
}
func (d *Demo) Install(_ context.Context, v VM, iso io.Reader) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var e error
	v, _, e = (VM{Engine: "qemu"}).configure(v, true)
	if e != nil {
		return e
	}
	if e = d.demoStorage(v); e != nil {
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
	if v.SHA256, e = saveISO(filepath.Join(temp, "boot.iso"), iso, v.ISOSize); e != nil {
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

func (d *Demo) demoNetworks() *VMNetworkList {
	list := &VMNetworkList{Items: []VMNetwork{d.vmNet}, Passt: true, Bridges: []string{"br0"}, Addresses: []string{"127.0.0.1", "192.168.8.16"}}
	for _, n := range d.customNets {
		list.Items = append(list.Items, n)
	}
	for i, n := range list.Items {
		list.Items[i].Ports = 0
		for _, v := range d.vms {
			for _, a := range v.adapters() {
				if (a.Source == "default" || a.Source == "vnet:"+n.Name) && a.networkName() == n.Name && v.State != "shut off" {
					list.Items[i].Ports++
				}
			}
		}
	}
	return list
}
func (d *Demo) demoNetwork(r Request) (Reply, error) {
	if r.Name == "" {
		r.Name = "default"
	}
	list := d.demoNetworks()
	i := slices.IndexFunc(list.Items, func(n VMNetwork) bool { return n.Name == r.Name })
	if r.Action == "create" {
		if i >= 0 || r.Network == nil || len(d.customNets) >= maxSubnets {
			return Reply{}, errVMNetwork
		}
		n, err := r.Network.network(r.Name, newID())
		if err != nil {
			return Reply{}, err
		}
		if err = validateSubnetSet(n, list.Items, nil); err != nil {
			return Reply{}, err
		}
		n.Token = newID()
		d.customNets[r.Name] = n
		return Reply{VMNetwork: &n}, nil
	}
	if i < 0 {
		return Reply{}, errVMNetwork
	}
	n := list.Items[i]
	if r.Action == "" {
		return Reply{VMNetwork: &n}, nil
	}
	if r.Token != n.Token {
		return Reply{}, errPlan
	}
	switch r.Action {
	case "delete", "edit":
		if n.Name == "default" || n.Active || n.Ports != 0 {
			return Reply{}, errors.New("请先停止自建网络")
		}
		if r.Action == "delete" {
			if n.Autostart {
				return Reply{}, errVMNetwork
			}
			for _, v := range d.vms {
				for _, a := range v.adapters() {
					if a.Source == "vnet:"+n.Name {
						return Reply{}, errors.New("仍有虚拟机使用此网络")
					}
				}
			}
			delete(d.customNets, n.Name)
			return Reply{}, nil
		}
		if r.Network == nil {
			return Reply{}, errVMNetwork
		}
		next, err := r.Network.network(r.Name, n.UUID)
		if err != nil {
			return Reply{}, err
		}
		if err = validateSubnetSet(next, list.Items, nil); err != nil {
			return Reply{}, err
		}
		next.Autostart = n.Autostart
		n = next
	default:
		next, _, err := n.change(r)
		if err != nil {
			return Reply{}, err
		}
		n = next
	}
	n.Token = newID()
	if n.Name == "default" {
		d.vmNet = n
	} else {
		d.customNets[n.Name] = n
	}
	return Reply{VMNetwork: &n}, nil
}

func (d *Demo) demoInterfaces(r Request) (Reply, error) {
	if d.linkDemo == nil {
		d.linkDemo = &Interfaces{Items: []InterfaceStatus{
			{Name: "enp1s0", MAC: "02:00:00:00:08:16", MTU: 1500, Up: true, Speed: 2500, Driver: "igc", Addresses: []string{"192.168.8.16/24"}, Gateway: "192.168.8.1", Config: LinkConfig{Mode: "dhcp", IPv6: true}, Token: newID()},
			{Name: "enp2s0", MAC: "02:00:00:00:08:17", MTU: 1500, Driver: "igc", Config: LinkConfig{Mode: "dhcp", IPv6: true}, Token: newID()},
		}}
	}
	list := d.linkDemo
	t := list.Trial
	if t != nil && t.Until.Before(time.Now()) {
		list.Trial = nil
		t = nil
		list.Warning = "网卡试用超时，已还原"
	}
	if r.Action == "" {
		return Reply{Interfaces: list}, nil
	}
	idx := slices.IndexFunc(list.Items, func(l InterfaceStatus) bool { return l.Name == r.Name })
	if idx < 0 {
		return Reply{}, errPlan
	}
	link := &list.Items[idx]
	if r.Action == "try" && t == nil && r.Token == link.Token && r.Link != nil {
		if err := r.Link.validate(); err != nil {
			return Reply{}, err
		}
		list.Trial = &LinkTrial{Name: link.Name, MAC: link.MAC, Config: *r.Link, Ready: true, Until: time.Now().Add(trialLifetime), ID: newID()}
		list.Warning = ""
	} else if t != nil && t.ID == r.Token && t.Name == r.Name && (r.Action == "restore" || r.Action == "keep") {
		if r.Action == "keep" {
			link.Config = t.Config
			link.Token = newID()
			link.Gateway = t.Config.Gateway
			if t.Config.Mode == "static" {
				link.Addresses = []string{t.Config.Address}
			} else {
				link.Gateway = "192.168.8.1"
				link.Addresses = []string{"192.168.8.16/24"}
			}
		}
		list.Trial = nil
	} else {
		return Reply{}, errPlan
	}
	return Reply{Interfaces: list}, nil
}
