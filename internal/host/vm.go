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

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const MaxISO int64 = 16 << 30

var hashPattern = regexp.MustCompile("^[a-fA-F0-9]{64}$")

func validVM(v VM) error {
	if !model.Name(v.Name) || v.CPUs < 1 || v.CPUs > 16 || v.Memory < 512 || v.Memory > 32768 || v.Disk < 4 || v.Disk > 512 || !hashPattern.MatchString(v.SHA256) {
		return errors.New("请输入合法名称、1 至 16 核、512 至 32768 MiB 内存、4 至 512 GiB 磁盘与 ISO 的 SHA-256")
	}
	return nil
}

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
	if v.Name != name || !uuid.MatchString(v.UUID) || validVM(v) != nil {
		return VM{}, errors.New("虚拟机记录错误")
	}
	got, e := m.virsh(ctx, "domuuid", "zslmnas-"+v.Name)
	if e != nil || got != v.UUID {
		return VM{}, errors.New("虚拟机身份不匹配")
	}
	return v, nil
}

// The XML contains only bounded numbers, trusted installation paths, a
// generated UUID and an ASCII name. No XML or CLI flags are accepted from users.
func domainXML(v VM, dir string) (string, error) {
	if validVM(v) != nil || !uuid.MatchString(v.UUID) || (v.Engine != "kvm" && v.Engine != "qemu") {
		return "", errors.New("虚拟机参数错误")
	}
	var escaped strings.Builder
	if e := xml.EscapeText(&escaped, []byte(dir)); e != nil {
		return "", e
	}
	network := ""
	if v.Network {
		network = `<interface type="network"><source network="default"/><model type="virtio"/></interface>`
	}
	return fmt.Sprintf(`<domain type="%s">
 <name>zslmnas-%s</name><uuid>%s</uuid>
 <memory unit="MiB">%d</memory><vcpu>%d</vcpu>
 <os><type arch="x86_64" machine="q35">hvm</type><boot dev="hd"/><boot dev="cdrom"/><bootmenu enable="yes" timeout="3000"/></os>
 <features><acpi/><apic/></features><clock offset="utc"/>
 <on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>
 <devices>
  <disk type="file" device="disk"><driver name="qemu" type="raw" cache="none" error_policy="stop"/><source file="%s/disk.raw"/><target dev="vda" bus="virtio"/></disk>
  <disk type="file" device="cdrom"><driver name="qemu" type="raw"/><source file="%s/boot.iso"/><target dev="sda" bus="sata"/><readonly/></disk>
  %s
  <input type="tablet" bus="usb"/>
  <graphics type="vnc"><listen type="socket"/></graphics>
  <video><model type="vga" heads="1"/></video>
  <memballoon model="none"/>
 </devices>
</domain>`, v.Engine, v.Name, v.UUID, v.Memory, v.CPUs, escaped.String(), escaped.String(), network), nil
}

func saveISO(dst string, r io.Reader, digest string, size int64) error {
	if size < 32774 || size > MaxISO {
		return errors.New("ISO 大小不符合要求")
	}
	f, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, size+1))
	if e != nil {
		return e
	}
	if n != size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), digest) {
		return errors.New("ISO 大小或 SHA-256 不符合要求")
	}
	var magic [5]byte
	if _, e = f.ReadAt(magic[:], 32769); e != nil || string(magic[:]) != "CD001" {
		return errors.New("仅支持包含 ISO 9660 标识的安装镜像")
	}
	// libvirt's DAC driver sets the QEMU owner at start. Never make even
	// a read-only installation image readable to other local users.
	if e = f.Chmod(0400); e != nil {
		return e
	}
	return f.Sync()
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

func (m *Machine) Install(ctx context.Context, v VM, iso io.Reader) error {
	if e := validVM(v); e != nil {
		return e
	}
	if runtime.GOARCH != "amd64" || !available(virsh) {
		return errors.New("需要 amd64 和 Debian libvirt/QEMU 套件")
	}
	if !m.vmMu.TryLock() {
		return errors.New("已有虚拟机任务正在运行")
	}
	defer m.vmMu.Unlock()
	names, e := m.virsh(ctx, "list", "--all", "--name")
	if e != nil {
		return e
	}
	if slices.Contains(strings.Fields(names), "zslmnas-"+v.Name) {
		return errors.New("同名虚拟机已存在")
	}
	if v.Network {
		active, e := m.virsh(ctx, "net-list", "--name")
		if e != nil || !slices.Contains(strings.Fields(active), "default") {
			return errors.New("默认 NAT 网络未启用，可选择隔离网络安装")
		}
	}
	dir := filepath.Join(m.images, v.Name)
	if e = absent(m.vmRecord(v.Name), dir); e != nil {
		return e
	}
	gid, e := m.imageRoot(true)
	if e != nil {
		return e
	}
	var stat syscall.Statfs_t
	if e = syscall.Statfs(m.images, &stat); e != nil {
		return e
	}
	diskSize := int64(v.Disk) << 30
	if v.ISOSize < 32774 || v.ISOSize > MaxISO {
		return errors.New("ISO 大小不符合要求")
	}
	const reserve = 4 << 30
	if int64(stat.Bavail)*stat.Bsize < diskSize+v.ISOSize+reserve {
		return errors.New("空间不足，虚拟机目录需能容纳虚拟磁盘、ISO 副本与 4 GiB 系统余量")
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		return e
	}
	keep := false
	defer func() {
		if !keep {
			os.Remove(filepath.Join(dir, "boot.iso"))
			os.Remove(filepath.Join(dir, "disk.raw"))
			os.Remove(dir)
		}
	}()
	if e = saveISO(filepath.Join(dir, "boot.iso"), iso, v.SHA256, v.ISOSize); e != nil {
		return e
	}
	if e = syscall.Statfs(m.images, &stat); e != nil {
		return e
	}
	if int64(stat.Bavail)*stat.Bsize < diskSize+reserve {
		return errors.New("空间已变化，取消虚拟机安装")
	}
	disk, e := os.OpenFile(filepath.Join(dir, "disk.raw"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	e = syscall.Fallocate(int(disk.Fd()), 0, 0, diskSize)
	if e == nil {
		e = disk.Sync()
	}
	if ce := disk.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return fmt.Errorf("无法预留虚拟磁盘空间：%w", e)
	}
	if e = privateImageDir(dir, gid); e != nil {
		return e
	}
	v.Engine = "qemu"
	if features().KVM {
		v.Engine = "kvm"
	}
	v.ISO = true
	v.UUID = newID()
	v.State = "creating"
	doc, e := domainXML(v, dir)
	if e != nil {
		return e
	}
	tmp, e := os.CreateTemp(m.db, ".domain-*.xml")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	if _, e = tmp.WriteString(doc); e != nil {
		tmp.Close()
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = secure.Save(m.vmRecord(v.Name), v); e != nil {
		return e
	}
	keep = true // Once definition starts, never destroy images on an uncertain result.
	stable := context.Background()
	if _, e = m.virsh(stable, "define", tmp.Name(), "--validate"); e != nil {
		return fmt.Errorf("注册失败，保留镜像与记录供检查：%w", e)
	}
	v.State = "shut off"
	if e = secure.Save(m.vmRecord(v.Name), v); e != nil {
		return e
	}
	_, e = m.virsh(stable, "start", v.UUID)
	if e != nil {
		return fmt.Errorf("已注册，启动失败：%w", e)
	}
	return nil
}

func (m *Machine) vmAction(ctx context.Context, req Request) (Reply, error) {
	if !m.vmMu.TryLock() {
		return Reply{}, errors.New("已有虚拟机任务正在运行")
	}
	defer m.vmMu.Unlock()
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
	switch req.Action {
	case "start", "shutdown", "reboot", "destroy":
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
			e = secure.Save(m.vmRecord(v.Name), v)
		}
	case "delete":
		state, err := m.virsh(ctx, "domstate", v.UUID)
		if err != nil || state != "shut off" || req.Confirm != "DELETE "+v.Name {
			return Reply{}, errors.New("请先关机并输入正确确认短语")
		}
		if _, e = m.imageRoot(false); e != nil {
			return Reply{}, e
		}
		dir := filepath.Join(m.images, v.Name)
		images, err := openDeleteImages(dir, v)
		if err != nil {
			return Reply{}, err
		}
		defer images.Close()
		if _, e = m.virsh(ctx, "undefine", v.UUID); e != nil {
			return Reply{}, e
		}
		// Remove only these two names at the already verified directory.
		// Failures leave the record available for operator recovery.
		for _, file := range []string{"boot.iso", "disk.raw"} {
			if e = images.Remove(file); e != nil {
				return Reply{}, e
			}
		}
		if e = os.Remove(dir); e != nil {
			return Reply{}, e
		}
		e = os.Remove(m.vmRecord(v.Name))
	default:
		e = errors.New("不支持的虚拟机操作")
	}
	return Reply{}, e
}

// Check the complete managed directory before undefining a domain. A
// changed layout requires human review and must leave the domain intact.
func openDeleteImages(dir string, v VM) (*os.Root, error) {
	mismatch := errors.New("虚拟机镜像目录或文件状态已改变，保留注册信息和数据")
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0710 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, mismatch
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			root.Close()
		}
	}()
	now, e := root.Stat(".")
	if e != nil || !os.SameFile(info, now) {
		return nil, mismatch
	}
	d, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	entries, e := d.Readdirnames(3)
	d.Close()
	if e != nil || len(entries) != 2 {
		return nil, mismatch
	}
	for _, name := range []string{"boot.iso", "disk.raw"} {
		f, e := root.Lstat(name)
		if e != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || f.Sys().(*syscall.Stat_t).Nlink != 1 || f.Sys().(*syscall.Stat_t).Dev != info.Sys().(*syscall.Stat_t).Dev {
			return nil, mismatch
		}
		if name == "disk.raw" && f.Size() != int64(v.Disk)<<30 || name == "boot.iso" && (f.Size() < 32774 || f.Size() > MaxISO) {
			return nil, mismatch
		}
	}
	ok = true
	return root, nil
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
