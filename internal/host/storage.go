package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

type Machine struct {
	replacementTickets map[string]replacementTicket
	shop               *shop.Manager
	docker             docker.Manager
	dockerMu           sync.RWMutex
	swapMu             sync.Mutex
	routeMu            sync.Mutex
	appDataMu          sync.RWMutex
	addonMu            sync.RWMutex
	addonCheckMu       sync.Mutex
	ups                upsMonitor
	links              linkState
	fw                 fwState
	checks, scans      sync.Map
	driveResults       sync.Map
	health             healthStore
	poolStates         sync.Map
	appliance          *appliance.Engine
	r                  runner
	db, volumes        string
	uid, gid           int
	plans              planner
	removals           removals
	storageOps         storageGate
	pendingWrites      map[string]time.Time // MD UUID -> first write-pending observation, only during inspection
	identityIssues     sync.Map             // volume name -> safe diagnostic from the last probe
	exportsMu          sync.Mutex
	vmMu               sync.RWMutex
	registry           local.Registry
}

func NewMachine(uid, gid int) *Machine {
	m := &Machine{appliance: appliance.New(), r: commands{}, registry: local.Registry(local.RuntimeDir), uid: uid, gid: gid, db: "/var/lib/zslm-nas-agent", volumes: "/srv/zslm-nas"}
	m.shop = shop.WithPlacement(m.db, m)
	return m
}

func (m *Machine) Do(ctx context.Context, v Request) (Reply, error) {
	if m.db != "" && slices.Contains([]string{"docker", "ups", "exports", "commit", "adopt", "mount", "vm", "vm-network", "pool-maintenance", "replace", "replace-plan", "recovery-check", "recovery-open", "fs-check", "fs-repair"}, v.Op) {
		gate, e := appliance.LockPackageUse(m.db, false)
		if e != nil {
			return Reply{}, e
		}
		defer gate.Close()
	}
	switch v.Op {
	case "report-storage":
		if err := m.storageOps.enter(ctx); err != nil {
			return Reply{}, err
		}
		defer m.storageOps.leave()
		loc, err := m.appLocation(scopeTools)
		if err != nil {
			return Reply{}, err
		}
		point, err := m.appRoot(loc)
		if err != nil {
			return Reply{}, err
		}
		pin, err := makeReportStorage(point, loc, m.uid, m.gid)
		if err != nil {
			return Reply{}, err
		}
		return Reply{ToolStorage: &pin}, nil
	case "docker":
		return m.manageDocker(ctx, v)
	case "swap":
		return m.swap(ctx, v)
	case "autotask":
		st, err := m.controlAutoTask(ctx, v)
		return Reply{AutoTask: &st}, err
	case "ups":
		return m.changeUPS(ctx, v)
	case "interfaces":
		return m.interfaces(ctx, v)
	case "firewall":
		return m.firewall(ctx, v)
	case "exports":
		return m.controlExports(ctx, v)
	case "sftp":
		return m.shareService(ctx, v)
	case "program":
		return m.program(ctx, v)
	case "power":
		return Reply{}, m.power(ctx, v)
	case "appliance":
		if v.System == nil || m.appliance == nil {
			return Reply{}, os.ErrPermission
		}
		switch v.System.Action {
		case "network", "network-keep", "network-restore":
			if !m.routeMu.TryLock() {
				return Reply{}, errors.New("正在启动镜像拉取或更新网络设置，请稍后再试")
			}
			defer m.routeMu.Unlock()
			if v.System.Action == "network" && m.docker.Pulling() {
				return Reply{}, errors.New("请等待 Docker 拉取结束或取消拉取后再修改网络")
			}
		}
		status, e := m.appliance.Do(ctx, *v.System)
		return Reply{System: &status}, e
	case "health":
		vs, e := m.records()
		info := m.healthReport(false)
		return Reply{Arrays: readArrays(), Volumes: vs, Health: &info, FSChecks: m.fsList(ctx, vs), UPS: m.upsInfo(false)}, e
	case "disk-settings", "disk-test", "pool-maintenance":
		if err := m.storageOps.enter(ctx); err != nil {
			return Reply{}, err
		}
		defer m.storageOps.leave()
		if !m.health.scan.TryLock() {
			return Reply{}, errors.New("磁盘健康采样中，请稍后再试")
		}
		defer m.health.scan.Unlock()
		if v.Op == "pool-maintenance" {
			return m.poolMaintenance(ctx, v)
		}
		return m.diskAction(ctx, v)
	case "smart-settings", "smart-scan":
		return m.scanAction(ctx, v)
	case "inventory", "monitor":
		disks, e := diskInventory(ctx, m.r, v.Op == "monitor")
		if e != nil {
			return Reply{}, e
		}
		vs, e := m.records()
		f := features()
		if e != nil {
			return Reply{}, e
		}
		reply, err := inventoryReply(disks, readArrays(), vs, &f)
		info := m.healthReport(true)
		m.markReusable(reply.Disks)
		for i, d := range reply.Disks {
			if d.Blocked == "" && smartRisk(Volume{Disks: []Disk{d}}, info) != "" {
				reply.Disks[i].Blocked = "SMART 故障待复查"
			}
		}
		reply.Health = &info
		if space, e := appliance.SystemVolume("/"); e == nil {
			reply.Space = &space
		}
		if err == nil {
			reply.DiskControls = m.diskControls(reply)
			reply.Maintenance = m.maintenanceList(reply)
			reply.FSChecks = m.fsList(ctx, vs)
			if v.Op == "inventory" {
				reply.AppStorage = m.appStorage(vs)
				if v.Name == "bindings" {
					m.inspectBindings(ctx, reply.AppStorage, vs)
				}
			}
		}
		return reply, err
	case "fs-result":
		return m.fsRequest(ctx, v)
	case "fs-check", "fs-repair", "recovery-status", "recovery-open", "replace-plan", "replace", "recovery-check":
		if err := m.storageOps.enter(ctx); err != nil {
			return Reply{}, err
		}
		defer m.storageOps.leave()
		if v.Op == "fs-check" || v.Op == "fs-repair" {
			return m.fsRequest(ctx, v)
		}
		return m.recoveryRequest(ctx, v)
	case "app-storage", "pool-label", "plan", "commit", "mount", "unmount", "unmount-check", "discover", "adopt", "delete-plan", "delete", "destroy-plan", "destroy", "reclaim", "reclaim-plan":
		if err := m.storageOps.enter(ctx); err != nil {
			return Reply{}, err
		}
		defer m.storageOps.leave()
		if slices.Contains([]string{"delete-plan", "delete", "destroy-plan", "destroy", "unmount", "unmount-check", "reclaim", "reclaim-plan"}, v.Op) {
			if !m.appDataMu.TryLock() {
				return Reply{}, errors.New("请等待应用数据操作完成")
			}
			defer m.appDataMu.Unlock()
			retire := v.Op != "unmount" && v.Op != "unmount-check"
			if e := m.appStorageDependency(ctx, v.Name, retire); e != nil {
				return Reply{}, e
			}
			if !m.vmMu.TryLock() {
				return Reply{}, errors.New("请等待虚拟机操作结束")
			}
			defer m.vmMu.Unlock()
			if e := m.libraryDependency(v.Name, retire); e != nil {
				return Reply{}, e
			}
			if e := m.guestDependency(ctx, v.Name, retire); e != nil {
				return Reply{}, e
			}
		}
		switch v.Op {
		case "app-storage":
			if !m.appDataMu.TryLock() {
				return Reply{}, errors.New("请等待应用数据操作完成")
			}
			defer m.appDataMu.Unlock()
			return Reply{}, m.setAppStorage(v)
		case "pool-label":
			return Reply{}, m.renamePool(v)
		case "reclaim", "reclaim-plan":
			return m.reclaim(ctx, v)
		case "unmount", "unmount-check":
			return m.detach(ctx, v)
		case "discover", "adopt":
			return m.discover(ctx, v)
		case "delete-plan", "delete", "destroy-plan", "destroy":
			return m.removeVolume(ctx, v)
		}
		return m.storage(ctx, v)
	case "smart":
		return smart(ctx, m.r, v.Name)
	case "services", "logs", "service", "plugin":
		if v.Op == "service" && v.Name == "docker.service" {
			return Reply{}, errors.New("请在「Docker → 运行库」管理引擎与存储池")
		}
		return manage(ctx, m.r, v)
	case "vms", "vm", "vm-network", "vm-networks":
		return m.vmAction(ctx, v)
	default:
		return Reply{}, errors.New("未知的主机操作")
	}
}

func (m *Machine) recordFile(name string) string {
	return filepath.Join(m.db, "array-"+name+".json")
}
func (m *Machine) savedVolumes() ([]Volume, error) {
	files, err := os.ReadDir(m.db)
	if err != nil {
		return nil, err
	}
	var out []Volume
	for _, entry := range files {
		name := entry.Name()
		if !strings.HasPrefix(name, "array-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("阵列记录类型无效")
		}
		file := filepath.Join(m.db, name)
		var v Volume
		if err = secure.Load(file, &v); err != nil {
			return nil, err
		}
		if v.Replacement != nil && !validRecoveryVolume(v) || !volumeName.MatchString(v.Name) || v.Name == "local" || m.recordFile(v.Name) != file || validFormat(v.Level, v.Filesystem, v.Name) != nil {
			return nil, errors.New("阵列记录无效")
		}
		out = append(out, v)
	}
	return out, nil
}

func (m *Machine) records() ([]Volume, error) {
	out, err := m.savedVolumes()
	if err != nil {
		return nil, err
	}
	for i := range out {
		v := &out[i]
		point := filepath.Join(m.volumes, v.Name)
		num, mounted := mountInfo(point)
		data, statErr := os.Lstat(filepath.Join(point, "data"))
		v.Active = mounted && num != ""
		v.Mounted = mounted && num != "" && statErr == nil && v.Stage == "ready" && m.registry.Match(v.Name, data, m.uid, m.gid, v.RegistrationID())
		v.Protection = m.protected(v.Name)
		if value, ok := m.poolStates.Load(v.Name); ok {
			v.PoolState = value.(string)
		}
		v.IdentityIssue = ""
		if issue, ok := m.identityIssues.Load(v.Name); ok {
			v.IdentityIssue = issue.(string)
		}
	}
	return out, nil
}
func absent(names ...string) error {
	for _, name := range names {
		if _, e := os.Lstat(name); !errors.Is(e, fs.ErrNotExist) {
			return fmt.Errorf("目标 %s 已存在或无法确认", filepath.Base(name))
		}
	}
	return nil
}

func (m *Machine) storage(ctx context.Context, req Request) (Reply, error) {
	if req.Op == "mount" {
		if !volumeName.MatchString(req.Name) || req.Name == "local" {
			return Reply{}, errPlan
		}
		var v Volume
		if e := secure.Load(m.recordFile(req.Name), &v); e != nil {
			return Reply{}, e
		}
		if v.Name != req.Name {
			return Reply{}, errPlan
		}
		if m.protected(v.Name) != "" {
			return Reply{}, m.resumeVolume(ctx, v)
		}
		if risk := smartRisk(v, m.healthReport(false)); risk != "" {
			return Reply{}, errors.New(risk)
		}
		return Reply{}, m.attach(ctx, v)
	}
	devices, e := readDisks(ctx, m.r)
	if e != nil {
		return Reply{}, e
	}
	records, e := m.savedVolumes()
	if e != nil {
		return Reply{}, e
	}
	if e = reserveRecorded(records, devices); e != nil {
		return Reply{}, e
	}
	m.markReusable(devices)
	var plan Plan
	if req.Op == "plan" {
		plan, e = m.plans.preview(req, devices, time.Now())
	} else {
		plan, e = m.plans.consume(req, devices, time.Now())
	}
	if e != nil {
		return Reply{}, e
	}
	if err := distinctPoolLabel(records, plan.Name, plan.DisplayName, false); err != nil {
		return Reply{}, err
	}
	if risk := smartRisk(Volume{Disks: plan.Disks}, m.healthReport(false)); risk != "" {
		return Reply{}, errors.New(risk)
	}
	f := features()
	if plan.Filesystem == "xfs" && !f.XFS {
		return Reply{}, errors.New("请在存储管理中安装 XFS 工具")
	}
	if e = backendAvailable(plan.Level, f); e != nil {
		return Reply{}, e
	}
	if e = absent(m.recordFile(plan.Name), filepath.Join(m.volumes, plan.Name), "/dev/md/gn_"+plan.Name); e != nil {
		return Reply{}, e
	}
	for _, d := range plan.Disks {
		if e = m.checkDrive(ctx, d); e != nil {
			return Reply{}, fmt.Errorf("%s 检查失败：%w", d.Name, e)
		}
	}
	if req.Op == "plan" {
		return Reply{Plan: &plan}, nil
	}
	if ctx.Err() != nil {
		return Reply{}, ctx.Err()
	}
	// Never let a browser disconnect interrupt an already authorized format.
	op, done := context.WithTimeout(context.Background(), 30*time.Minute)
	defer done()
	return Reply{}, m.create(op, plan)
}

func arguments(plan Plan) []string {
	name := "gn_" + plan.Name
	args := []string{"--create", "/dev/md/" + name, "--metadata=1.2", "--name=" + name, "--level=" + plan.Level, "--raid-devices=" + strconv.Itoa(len(plan.Disks))}
	if plan.Level == "10" {
		args = append(args, "--layout=n2")
	}
	for _, d := range plan.Disks {
		args = append(args, "/dev/"+d.Name)
	}
	return args
}

func matches(a Array, p Plan) bool {
	// mdadm normally builds RAID5 with the last member as a spare. This
	// exception identifies only the array just created on our blank disks.
	// It never authorizes mounting or publishing a degraded filesystem.
	building := p.Level == "5" && a.Degraded == 1 && (a.Sync == "recover" || a.Sync == "resync")
	if !mdName.MatchString(a.Device) || !uuid.MatchString(a.UUID) ||
		a.Level != "raid"+p.Level || len(a.Disks) != len(p.Disks) || a.Size <= 0 ||
		!a.WritableState() || a.Degraded != 0 && !building {
		return false
	}
	for i, d := range p.Disks {
		if d.Name != a.Disks[i] {
			return false
		}
	}
	return true
}

func createdArray(ctx context.Context, p Plan) (Array, error) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	end := time.NewTimer(20 * time.Second)
	defer end.Stop()
	for {
		for _, a := range readArrays() {
			if !matches(a, p) {
				continue
			}
			if _, e := os.Stat("/dev/" + a.Device); e == nil {
				return a, nil
			}
		}
		select {
		case <-ctx.Done():
			return Array{}, ctx.Err()
		case <-end.C:
			return Array{}, errors.New("未找到成员完全匹配的新阵列，已停止格式化")
		case <-t.C:
		}
	}
}

func (m *Machine) create(ctx context.Context, p Plan) error {
	v := Volume{Filesystem: p.Filesystem, Name: p.Name, DisplayName: p.DisplayName, Level: p.Level, Disks: p.Disks, Stage: "creating", Created: time.Now().UTC()}
	file := m.recordFile(p.Name)
	if e := secure.Save(file, v); e != nil {
		return e
	}
	// Check kernel disk generation again at the last possible point.
	for _, d := range p.Disks {
		if diskField(d.Name, "diskseq") != d.Sequence || diskField(d.Name, "dev") != d.Device || !empty("/sys/class/block/"+d.Name+"/holders") {
			return errPlan
		}
	}
	if isZFS(p.Level) {
		if err := m.consumeReleases(p.Disks); err != nil {
			return err
		}
		return m.createZFS(ctx, v)
	}
	if p.Level == "single" {
		if len(p.Disks) != 1 {
			return errPlan
		}
		return m.formatBlock(ctx, v, "/dev/"+p.Disks[0].Name)
	}
	if err := m.consumeReleases(p.Disks); err != nil {
		return err
	}
	log.Printf("creating RAID%s volume %s using %d disks", p.Level, p.Name, len(p.Disks))
	if _, e := m.r.run(ctx, 2*time.Minute, nil, mdadm, arguments(p)...); e != nil {
		return fmt.Errorf("创建失败，保留恢复记录：%w", e)
	}
	a, e := createdArray(ctx, p)
	if e != nil {
		return e
	}
	v.UUID = a.UUID
	v.Stage = "assembled"
	if e = secure.Save(file, v); e != nil {
		return e
	}
	dev := "/dev/" + a.Device
	// Recreating the same layout can expose the prior filesystem superblock
	// inside a freshly created MD, beyond the member metadata. Limit this
	// cleanup to the just-created device, after checking every slave again.
	if slices.ContainsFunc(p.Disks, func(d Disk) bool { return d.Reusable }) {
		if !generationUnchanged(p.Disks) || diskField(a.Device, "md/uuid") != v.UUID || !empty("/sys/class/block/"+a.Device+"/holders") {
			return errPlan
		}
		if _, e = m.r.run(ctx, time.Minute, nil, wipefs, "--lock=yes", "--all", "--types", "ext4,xfs", dev); e != nil {
			return e
		}
	}
	if e = noSignatures(ctx, m.r, dev); e != nil {
		return e
	}
	if !generationUnchanged(p.Disks) || diskField(a.Device, "md/uuid") != v.UUID || !empty("/sys/class/block/"+a.Device+"/holders") {
		return errPlan
	}
	return m.formatBlock(ctx, v, dev)
}

func (m *Machine) formatBlock(ctx context.Context, v Volume, dev string) error {
	file := m.recordFile(v.Name)
	cmd, args, err := formatCommand(v)
	if err != nil {
		return err
	}
	if v.Level == "single" {
		if len(v.Disks) != 1 || dev != "/dev/"+v.Disks[0].Name || !generationUnchanged(v.Disks) {
			return errPlan
		}
		if err := m.checkDrive(ctx, v.Disks[0]); err != nil {
			return err
		}
		if err := m.consumeReleases(v.Disks); err != nil {
			return err
		}
	}
	if !generationUnchanged(v.Disks) {
		return errPlan
	}
	var e error
	if _, e = m.r.run(ctx, 20*time.Minute, nil, cmd, append(args, dev)...); e != nil {
		return fmt.Errorf("格式化未完成，禁止自动重试：%w", e)
	}
	v.FSID, e = m.filesystemID(ctx, dev, v.format())
	if e != nil {
		return e
	}
	// Never publish a new MD volume until initial parity/mirror construction
	// finishes. The watchdog can finish first attachment after a long sync or
	// reboot, but will never repeat mkfs or recreate the array.
	if v.Level != "single" {
		v.Stage = "syncing"
		return secure.Save(file, v)
	}
	v.Stage = "formatted"
	if e = secure.Save(file, v); e != nil {
		return e
	}
	return m.attach(ctx, v)
}

func (m *Machine) filesystemID(ctx context.Context, dev, expected string) (string, error) {
	b, e := m.r.run(ctx, 15*time.Second, nil, blkid, "-p", "-o", "export", dev)
	if e != nil {
		return "", e
	}
	var id, kind string
	seenID, seenType := false, false
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "UUID":
			if seenID {
				return "", errors.New("文件系统 UUID 信息重复")
			}
			seenID, id = true, v
		case "TYPE":
			if seenType {
				return "", errors.New("文件系统类型信息重复")
			}
			seenType, kind = true, v
		}
	}
	if !blockFormat(expected) || kind != expected || !uuid.MatchString(id) {
		return "", errors.New("文件系统格式或 UUID 与预期不符")
	}
	return id, nil
}

// mountInfo returns an empty device for an existing but unsafe mount.
func mountInfo(dir string) (string, bool) {
	b, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return "", true
	}
	return parseMounts(string(b), dir)
}
func parseMounts(data, dir string) (string, bool) {
	found := false
	dev := ""
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[4] != dir {
			continue
		}
		if found || len(fields) < 10 {
			return "", true
		}
		found = true
		flags := strings.Split(fields[5], ",")
		if fields[3] == "/" && (strings.Contains(line, " - ext4 ") || strings.Contains(line, " - xfs ") || strings.Contains(line, " - zfs ")) && slices.Contains(flags, "nodev") && slices.Contains(flags, "nosuid") && slices.Contains(flags, "noexec") && slices.Contains(flags, "rw") {
			dev = fields[2]
		}
	}
	return dev, found
}

// A last-resort udev assembly may expose the correct UUID with missing
// members. It must not automatically turn into a new writable mount.
func mountCandidate(v Volume, a Array) error {
	if a.UUID != v.UUID || a.Level != "raid"+v.Level || len(a.Disks) != len(v.Disks) || a.Size <= 0 || !a.WritableState() {
		return errors.New("阵列未就绪或成员不完整，拒绝挂载")
	}
	if a.Degraded != 0 || v.Stage != "ready" && a.Sync != "idle" {
		return errors.New("阵列降级或状态未知，请先核实所有成员并完成恢复")
	}
	return nil
}

var errFSID = errors.New("文件系统格式或 UUID 已改变，拒绝挂载")

func (m *Machine) attach(ctx context.Context, v Volume) error {
	v.IdentityIssue = ""
	err := m.attachVolume(ctx, v)
	switch {
	case errors.Is(err, errIdentity), errors.Is(err, errFSID), errors.Is(err, errFSPending):
		m.identityIssues.Store(v.Name, err.Error())
	case err == nil:
		m.identityIssues.Delete(v.Name)
	}
	return err
}

func (m *Machine) attachVolume(ctx context.Context, v Volume) error {
	if v.Replacement != nil {
		return errRebuilding
	}
	if validFormat(v.Level, v.Filesystem, v.Name) != nil || !volumeName.MatchString(v.Name) || v.Name == "local" || (v.Stage != "formatted" && v.Stage != "ready" && v.Stage != "syncing" && v.Stage != "offline" && v.Stage != "adopting") || v.Stage == "syncing" && (v.Level == "single" || isZFS(v.Level)) {
		return errPlan
	}
	if err := m.fsAllowed(ctx, v, true); err != nil {
		return err
	}
	if isZFS(v.Level) {
		return m.attachZFS(ctx, v)
	}
	if v.Level == "single" {
		if len(v.Disks) != 1 || !uuid.MatchString(v.FSID) || v.UUID != "" {
			return errPlan
		}
		d, err := m.singleMountSource(ctx, v, func(ctx context.Context) (Disk, error) {
			members, err := m.resolve(ctx, v)
			if err != nil {
				return Disk{}, err
			}
			d := members[0]
			if !m.allowedSingleMounts(v, d.Mounts) || !empty("/sys/class/block/"+d.Name+"/holders") {
				return Disk{}, errIdentity
			}
			return d, nil
		})
		if err != nil {
			return err
		}
		return m.attachBlock(ctx, v, d.Name, []Disk{d})
	}
	if !uuid.MatchString(v.UUID) || !uuid.MatchString(v.FSID) {
		return errors.New("阵列未安全完成初始化，禁止自动续写，请对照恢复文档")
	}
	var selected Array
	name := ""
	for _, a := range readArrays() {
		if a.UUID == v.UUID && a.Level == "raid"+v.Level {
			if name != "" {
				return errors.New("发现重复的阵列 UUID")
			}
			if err := mountCandidate(v, a); err != nil {
				return err
			}
			selected = a
			name = a.Device
		}
	}
	if !mdName.MatchString(name) {
		return errors.New("内核尚未组装该 UUID 的阵列")
	}
	members, e := m.currentMembers(ctx, v, selected)
	if e != nil {
		return e
	}
	return m.attachBlock(ctx, v, name, members)
}

func (m *Machine) attachBlock(ctx context.Context, v Volume, name string, members []Disk) error {
	dev := "/dev/" + name
	id, e := m.filesystemID(ctx, dev, v.format())
	if e != nil {
		return e
	}
	if id != v.FSID {
		return errFSID
	}
	number := diskField(name, "dev")
	if !deviceNumber.MatchString(number) {
		return errPlan
	}
	dir := filepath.Join(m.volumes, v.Name)
	if e = os.Mkdir(dir, 0755); e != nil && !errors.Is(e, fs.ErrExist) {
		return e
	}
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("挂载点不安全")
	}
	if _, mounted := mountInfo(dir); !mounted {
		if !empty(dir) || !generationUnchanged(members) || v.Level != "single" && diskField(name, "md/uuid") != v.UUID {
			return errPlan
		}
		if _, e = m.r.run(ctx, 60*time.Second, nil, mount, "-i", "-t", v.format(), "-o", "rw,nodev,nosuid,noexec", dev, dir); e != nil {
			return e
		}
	}
	if device, ok := mountInfo(dir); !ok || device != number || !mountSource(dir, v.format(), dev, false) || !generationUnchanged(members) || v.Level != "single" && diskField(name, "md/uuid") != v.UUID {
		return errors.New("挂载身份或选项不符")
	}
	return m.publish(ctx, v, dir)
}

func (m *Machine) publish(ctx context.Context, v Volume, dir string) error {
	data := filepath.Join(dir, "data")
	if v.Stage == "formatted" || v.Stage == "syncing" {
		if e := os.Mkdir(data, 0700); e != nil && !errors.Is(e, fs.ErrExist) {
			return e
		}
		dataInfo, err := os.Lstat(data)
		rootInfo, rootErr := os.Lstat(dir)
		if err != nil || rootErr != nil || !dataInfo.IsDir() || !empty(data) || dataInfo.Sys().(*syscall.Stat_t).Dev != rootInfo.Sys().(*syscall.Stat_t).Dev {
			return local.ErrVolume
		}
		fd, e := syscall.Open(data, syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		defer syscall.Close(fd)
		if e = syscall.Fchown(fd, m.uid, m.gid); e != nil {
			return e
		}
		if e = syscall.Fchmod(fd, 0700); e != nil {
			return e
		}
		if e = syscall.Fsync(fd); e != nil {
			return e
		}
		v.Stage = "ready"
		if e = secure.Save(m.recordFile(v.Name), v); e != nil {
			return e
		}
	}
	fi, e := os.Lstat(data)
	if e != nil || !fi.IsDir() || int(fi.Sys().(*syscall.Stat_t).Uid) != m.uid || fi.Mode().Perm() != 0700 {
		return errors.New("卷数据目录身份或权限错误")
	}
	if v.Stage == "adopting" || v.Stage == "offline" {
		root, err := os.Lstat(dir)
		if err != nil || !root.IsDir() || root.Mode().Perm()&0022 != 0 || root.Sys().(*syscall.Stat_t).Uid != 0 ||
			fi.Sys().(*syscall.Stat_t).Dev != root.Sys().(*syscall.Stat_t).Dev || int(fi.Sys().(*syscall.Stat_t).Gid) != m.gid {
			return local.ErrVolume
		}
		v.Stage = "ready"
		if err = secure.Save(m.recordFile(v.Name), v); err != nil {
			return err
		}
	}
	return m.registry.Publish(m.volumes, v.Name, m.uid, m.gid, v.RegistrationID())
}

// RegistrationID identifies one creation or adoption. An inventory value
// is only a hint: the web process still checks the live root-owned marker.
func (v Volume) RegistrationID() string {
	return secure.Digest(strings.Join([]string{"volume-v1", v.Name, v.Level, v.format(), v.UUID, v.FSID, v.Created.UTC().Format(time.RFC3339Nano)}, "\x00"))
}

// Restore never creates pools or filesystems. Debian assembles MD arrays.
// Only registered identities are mounted. Protected volumes stay offline.
func (m *Machine) Restore(ctx context.Context) {
	m.restoreFirewall(ctx)
	go m.restoreSwap(ctx)
	m.restoreLinks()
	go m.watchUPS(ctx)
	defer func() { go m.watchStorage(ctx) }()
	if m.appliance != nil {
		go m.appliance.WatchNetwork(ctx)
	}
	if err := m.storageOps.enter(ctx); err != nil {
		log.Printf("storage restore: %v", err)
		return
	}
	restored := false
	defer func() {
		m.storageOps.leave()
		if restored {
			go m.restoreContainers(ctx)
			go m.restoreTask(ctx)
		}
	}()
	list, e := m.records()
	if e != nil {
		log.Print(e)
		return
	}
	for _, v := range list {
		if v.Protection != "" || v.Replacement != nil {
			_ = m.registry.Revoke(v.Name)
			continue
		}
		if v.Stage == "offline" {
			continue
		}
		if v.Stage == "syncing" {
			continue // inspectStorage evaluates health and the initial sync
		}
		if risk := smartRisk(v, m.healthReport(false)); risk != "" {
			m.protect(ctx, v, risk)
			continue
		}
		if e = m.attach(ctx, v); e != nil {
			log.Printf("volume %s not restored: %v", v.Name, e)
		}
	}
	restored = true
}
