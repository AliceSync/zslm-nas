package host

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const MaxISO int64 = 16 << 30

var hashPattern = regexp.MustCompile("^[a-fA-F0-9]{64}$")

func newID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func (m *Machine) virsh(ctx context.Context, args ...string) (string, error) {
	b, e := m.r.run(ctx, 60*time.Second, nil, virsh, append([]string{"--connect", "qemu:///system"}, args...)...)
	return strings.TrimSpace(string(b)), e
}

func (m *Machine) vmRecord(name string) string { return filepath.Join(m.db, "vm-"+name+".json") }

func (m *Machine) knownVM(ctx context.Context, name string) (VM, error) {
	if !model.Name(name) {
		return VM{}, errors.New("虚拟机名称无效")
	}
	var v VM
	if e := secure.Load(m.vmRecord(name), &v); e != nil {
		return VM{}, e
	}
	if v.Name != name || !uuid.MatchString(v.UUID) || v.Revision == 0 || !hashPattern.MatchString(v.SHA256) || validVM(v) != nil {
		return VM{}, errors.New("虚拟机记录错误")
	}
	got, e := m.virsh(ctx, "domuuid", "zslmnas-"+v.Name)
	if e != nil || got != v.UUID {
		return VM{}, errors.New("虚拟机身份不匹配")
	}
	return v, nil
}

func saveISO(dst string, r io.Reader, size int64) (string, error) {
	if size < 32774 || size > MaxISO {
		return "", errors.New("ISO 大小不符合要求")
	}
	f, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, size+1))
	if e != nil {
		return "", e
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if n != size {
		return "", errors.New("ISO 大小发生变化或传输不完整")
	}
	var magic [5]byte
	if _, e = f.ReadAt(magic[:], 32769); e != nil || string(magic[:]) != "CD001" {
		return "", errors.New("仅支持包含 ISO 9660 标识的安装镜像")
	}
	// libvirt's DAC driver sets the QEMU owner at start. Never make even
	// a read-only installation image readable to other local users.
	if e = f.Chmod(0400); e != nil {
		return "", e
	}
	if e = f.Sync(); e != nil {
		return "", e
	}
	// Read back the private copy and verify it against the source stream.
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return "", e
	}
	h.Reset()
	if n, e = io.Copy(h, f); e != nil || n != size || hex.EncodeToString(h.Sum(nil)) != sum {
		return "", errors.New("写入的 ISO 副本校验失败")
	}
	return sum, nil
}

func qemuGID() (int, error) {
	group, e := user.LookupGroup("libvirt-qemu")
	if e != nil {
		return 0, errors.New("缺少 Debian libvirt-qemu 专用组")
	}
	gid, e := strconv.Atoi(group.Gid)
	if e != nil || gid <= 0 {
		return 0, errors.New("libvirt-qemu 组无效")
	}
	return gid, nil
}

func privateImageDir(path string, gid int) error {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || gid <= 0 || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("虚拟机目录的所有者或权限异常")
	}
	if e = f.Chown(0, gid); e != nil {
		return e
	}
	if e = f.Chmod(0710); e != nil {
		return e
	}
	return f.Sync()
}

// Reserve the managed parent for root and the standard Debian QEMU group.
// The Web process receives ISO bytes through the file service and has no
// direct filesystem access to this directory.
func (m *Machine) imageRoot(create bool) (int, error) {
	gid, e := qemuGID()
	if e != nil {
		return 0, e
	}
	for _, dir := range []string{filepath.Dir(filepath.Dir(m.images)), filepath.Dir(m.images), m.images} {
		if create {
			mode := os.FileMode(0711)
			if dir == m.images {
				mode = 0700
			}
			if e := os.Mkdir(dir, mode); e != nil && !errors.Is(e, os.ErrExist) {
				return 0, e
			}
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return 0, err
		}
		if !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return 0, errors.New("虚拟机目录不受信任")
		}
	}
	return gid, privateImageDir(m.images, gid)
}

func (m *Machine) Install(ctx context.Context, input VM, iso io.Reader) error {
	if runtime.GOARCH != "amd64" || !available(virsh) {
		return errors.New("需要 amd64 和 Debian libvirt/QEMU 套件")
	}
	if !m.vmMu.TryLock() {
		return errors.New("已有虚拟机任务正在运行")
	}
	defer m.vmMu.Unlock()
	engine := "qemu"
	if features().KVM {
		engine = "kvm"
	}
	v, slots, e := (VM{Engine: engine}).configure(input, true)
	if e != nil {
		return e
	}
	if v.ISOSize < 32774 || v.ISOSize > MaxISO {
		return errors.New("ISO 大小不符合要求")
	}
	names, e := m.virsh(ctx, "list", "--all", "--name")
	if e != nil {
		return e
	}
	if slices.Contains(strings.Fields(names), "zslmnas-"+v.Name) {
		return errors.New("同名虚拟机已存在")
	}
	if v.Firmware == "uefi" && !firmwareReady() {
		return errors.New("请先从系统软件包安装 Debian ovmf 固件")
	}
	if e = m.networkReady(ctx, v); e != nil {
		return e
	}
	if e = m.bindGuestPools(&v, slots); e != nil {
		return e
	}
	dir := filepath.Join(m.images, v.Name)
	if e = absent(m.vmRecord(v.Name), dir); e != nil {
		return e
	}
	gid, e := m.imageRoot(true)
	if e != nil {
		return e
	}
	allocation, e := appliance.LockAllocation(m.db)
	if e != nil {
		return e
	}
	defer allocation.Close()
	if e = imageCapacity(m.images, v.ISOSize, true); e != nil {
		return e
	}
	plan := new(imagePlan)
	defer plan.rollback()
	if e = plan.mkdir(dir, gid, true); e != nil {
		return e
	}
	boot := filepath.Join(dir, "boot.iso")
	plan.files = append(plan.files, boot)
	if v.SHA256, e = saveISO(boot, iso, v.ISOSize); e != nil {
		return e
	}
	if e = m.allocateDisks(ctx, v, slots, gid, plan); e != nil {
		return e
	}
	checks, e := m.verifyGuest(v)
	if e != nil {
		return e
	}
	checks.close()
	if e = ctx.Err(); e != nil {
		return e
	}
	v.State = "shut off"
	plan.keep, e = m.saveGuest(v)
	if e != nil {
		return e
	}
	if e = m.defineVM(v); e != nil {
		names, probe := m.virsh(context.Background(), "list", "--all", "--name")
		if probe == nil && !slices.Contains(strings.Fields(names), "zslmnas-"+v.Name) && os.Remove(m.vmRecord(v.Name)) == nil {
			plan.keep = false
			return fmt.Errorf("注册虚拟机失败，已撤销新建镜像：%w", e)
		}
		return fmt.Errorf("注册状态不明，保留磁盘和配置供核对：%w", e)
	}
	if _, e = m.virsh(context.Background(), "start", v.UUID); e != nil {
		return fmt.Errorf("已注册，启动失败：%w", e)
	}
	return nil
}

func (m *Machine) defineVM(v VM) error {
	doc, e := domainXML(v, filepath.Join(m.images, v.Name), m.volumes)
	if e != nil {
		return e
	}
	tmp, e := os.CreateTemp(m.db, ".domain-*.xml")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.WriteString(doc)
	if e = errors.Join(e, tmp.Close()); e != nil {
		return e
	}
	_, e = m.virsh(context.Background(), "define", tmp.Name(), "--validate")
	return e
}

func (m *Machine) changeHardware(ctx context.Context, v VM, r Request) error {
	if r.Hardware == nil {
		return errors.New("缺少虚拟硬件参数")
	}
	next, added, e := v.configure(*r.Hardware, false)
	if e != nil {
		return e
	}
	if e = m.networkReady(ctx, next); e != nil {
		return e
	}
	if e = m.bindGuestPools(&next, added); e != nil {
		return e
	}
	gid, e := m.imageRoot(false)
	if e != nil {
		return e
	}
	if slices.ContainsFunc(next.Disks, func(d VMDisk) bool { return d.Pool == "local" && slices.Contains(added, d.Slot) }) {
		allocation, err := appliance.LockAllocation(m.db)
		if err != nil {
			return err
		}
		defer allocation.Close()
	}
	plan := new(imagePlan)
	defer plan.rollback()
	if e = m.allocateDisks(ctx, next, added, gid, plan); e != nil {
		return e
	}
	checks, e := m.verifyGuest(next)
	if e != nil {
		return e
	}
	checks.close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if e = m.requireStopped(ctx, v); e != nil {
		return e
	}
	return m.commitGuestEdit(v, next, plan)
}

// A directory sync may fail after the atomic rename. Never remove a disk
// referenced by an already-published record, even on a durability error.
func (m *Machine) saveGuest(next VM) (bool, error) {
	path := m.vmRecord(next.Name)
	e := secure.Save(path, next)
	if e == nil {
		return true, nil
	}
	var stored VM
	if probe := secure.Load(path, &stored); probe != nil && !os.IsNotExist(probe) || stored.UUID == next.UUID && stored.Revision == next.Revision {
		return true, fmt.Errorf("无法确认配置已持久化，请核对磁盘和虚拟机定义：%w", e)
	}
	return false, e
}

func (m *Machine) commitGuestEdit(v, next VM, plan *imagePlan) error {
	// A failed define can still have reached libvirt. Restore the old
	// definition before removing any newly allocated images.
	e := m.defineVM(next)
	if e == nil {
		plan.keep, e = m.saveGuest(next)
		if plan.keep {
			return e
		}
	}
	if e != nil {
		if restore := m.defineVM(v); restore != nil {
			plan.keep = true
			return fmt.Errorf("编辑失败，恢复原配置也失败，保留全部镜像供核对：%w", errors.Join(e, restore))
		}
		return fmt.Errorf("已恢复原配置：%w", e)
	}
	return nil
}

func (m *Machine) requireStopped(ctx context.Context, v VM) error {
	state, err := m.virsh(ctx, "domstate", v.UUID)
	if err != nil || state != "shut off" {
		return errors.New("请先在虚拟机中正常关机，再操作虚拟硬件或镜像")
	}
	return nil
}

func (m *Machine) deleteDetached(v VM, req Request, folders imageFolders) error {
	next, d, e := v.dropDisk(req)
	if e != nil {
		return e
	}
	name := v.diskName(d)
	for _, dir := range folders {
		if old, ok := dir.files[name]; !ok || old != d {
			continue
		}
		tmp := ".removing-" + secure.Random(12)
		if e = dir.root.Rename(name, tmp); e != nil {
			return e
		}
		if committed, err := m.saveGuest(next); err != nil {
			if committed {
				return fmt.Errorf("磁盘保留为 %s 供核对：%w", tmp, err)
			}
			return errors.Join(err, dir.root.Rename(tmp, name))
		}
		if e = dir.root.Remove(tmp); e != nil {
			return e
		}
		local := filepath.Join(m.images, v.Name)
		remaining := guestFolders(next, local, m.volumes)
		base := v.diskBase(d, local, m.volumes)
		for p := dir.path; remaining[p] == nil; p = filepath.Dir(p) {
			if err := os.Remove(p); err != nil {
				return err
			}
			if p == base {
				break
			}
		}
		return nil
	}
	return errGuestFiles
}

func (m *Machine) vmAction(ctx context.Context, req Request) (Reply, error) {
	if req.Op == "vms" || req.Op == "vm-networks" || req.Op == "vm-network" && req.Action == "" {
		if !m.vmMu.TryRLock() {
			return Reply{}, errors.New("已有虚拟机任务正在运行")
		}
		defer m.vmMu.RUnlock()
	} else {
		if !m.vmMu.TryLock() {
			return Reply{}, errors.New("已有虚拟机任务正在运行")
		}
		defer m.vmMu.Unlock()
	}
	if req.Op == "vm-networks" {
		return Reply{VMNets: m.networkList(ctx)}, nil
	}
	if req.Op == "vm-network" {
		return m.vmNetwork(ctx, req)
	}
	if req.Op == "vms" {
		f := features()
		out := Reply{Features: &f}
		files, e := filepath.Glob(m.vmRecord("*"))
		if e != nil {
			return out, e
		}
		for _, file := range files {
			var v VM
			if e = secure.Load(file, &v); e != nil {
				return out, e
			}
			if !model.Name(v.Name) || file != m.vmRecord(v.Name) {
				return out, errors.New("虚拟机名称与记录不符")
			}
			if _, e = m.knownVM(ctx, v.Name); e != nil {
				v.State = "unknown"
			} else if v.State, e = m.virsh(ctx, "domstate", v.UUID); e != nil {
				v.State = "unknown"
			}
			out.VMs = append(out.VMs, v)
		}
		return out, nil
	}
	v, e := m.knownVM(ctx, req.Name)
	if e != nil {
		return Reply{}, e
	}
	if req.Action != "configure" && (req.Token != v.UUID || req.Revision != v.Revision) {
		return Reply{}, errors.New("虚拟机身份或配置已变化，请刷新")
	}
	switch req.Action {
	case "start":
		if _, e = m.imageRoot(false); e != nil {
			return Reply{}, e
		}
		folders, err := m.verifyGuest(v)
		if err != nil {
			return Reply{}, err
		}
		defer folders.close()
		if err = m.validateSources(ctx, v); err != nil {
			return Reply{}, err
		}
		if err = m.networkReady(ctx, v); err != nil {
			return Reply{}, err
		}
		_, e = m.virsh(ctx, "start", v.UUID)
	case "shutdown", "reboot", "destroy":
		_, e = m.virsh(ctx, req.Action, v.UUID)
	case "eject":
		state, err := m.virsh(ctx, "domstate", v.UUID)
		if err != nil {
			return Reply{}, err
		}
		args := []string{"change-media", v.UUID, "sda", "--eject", "--config"}
		if state == "running" {
			args = append(args, "--live")
		}
		if _, e = m.virsh(ctx, args...); e == nil {
			v.ISO = false
			v.Revision++
			e = secure.Save(m.vmRecord(v.Name), v)
		}
	case "configure", "delete-disk", "delete":
		if e = m.requireStopped(ctx, v); e != nil {
			return Reply{}, e
		}
		if req.Action == "delete" && req.Confirm != "DELETE "+v.Name {
			return Reply{}, errors.New("删除虚拟机须输入正确确认短语")
		}
		if _, e = m.imageRoot(false); e != nil {
			return Reply{}, e
		}
		folders, err := m.verifyGuest(v)
		if err != nil {
			return Reply{}, err
		}
		defer folders.close()
		if err = m.validateSources(ctx, v); err != nil {
			return Reply{}, err
		}
		if req.Action == "configure" {
			return Reply{}, m.changeHardware(ctx, v, req)
		}
		if req.Action == "delete-disk" {
			return Reply{}, m.deleteDetached(v, req, folders)
		}
		args := []string{"undefine", v.UUID}
		if v.Firmware == "uefi" {
			args = append(args, "--nvram")
		}
		if _, e = m.virsh(ctx, args...); e != nil {
			return Reply{}, e
		}
		for _, dir := range folders {
			for name, disk := range dir.files {
				if disk.Format == imageDirectory {
					continue
				}
				if e = dir.root.Remove(name); e != nil {
					return Reply{}, e
				}
			}
			if e = os.Remove(dir.path); e != nil {
				return Reply{}, e
			}
		}
		e = os.Remove(m.vmRecord(v.Name))
	default:
		e = errors.New("不支持的虚拟机操作")
	}
	return Reply{}, e
}

func vncSocket(raw string, v VM) (string, error) {
	var doc struct {
		ID       string `xml:"uuid"`
		Graphics []struct {
			Type   string `xml:"type,attr"`
			Listen struct {
				Type   string `xml:"type,attr"`
				Socket string `xml:"socket,attr"`
			} `xml:"listen"`
		} `xml:"devices>graphics"`
	}
	if xml.Unmarshal([]byte(raw), &doc) != nil || doc.ID != v.UUID {
		return "", errors.New("无法验证图形控制台")
	}
	for _, g := range doc.Graphics {
		p := g.Listen.Socket
		if g.Type != "vnc" || g.Listen.Type != "socket" || filepath.Clean(p) != p || filepath.Base(p) != "vnc.sock" {
			continue
		}
		if strings.HasPrefix(p, "/var/lib/libvirt/qemu/domain-") || strings.HasPrefix(p, "/run/libvirt/qemu/domain-") {
			return p, nil
		}
	}
	return "", errors.New("没有可用的本地 VNC 套接字，请确认虚拟机已启动")
}

func (m *Machine) Console(ctx context.Context, name string) (net.Conn, error) {
	v, e := m.knownVM(ctx, name)
	if e != nil {
		return nil, e
	}
	raw, e := m.virsh(ctx, "dumpxml", v.UUID)
	if e != nil {
		return nil, e
	}
	socket, e := vncSocket(raw, v)
	if e != nil {
		return nil, e
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
}
