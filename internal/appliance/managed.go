package appliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sharing"
	"github.com/AliceSync/zslm-nas/internal/ups"
)

// Only record fresh installs from a reviewed plan, never take ownership of
// packages found by diffing the image baseline. The latter may have been
// installed by an administrator, another program or a system upgrade.
type ManagedPackage struct {
	Origin    string    `json:"origin"`
	Installed time.Time `json:"installed"`
	Version   string    `json:"version"`
	Pending   bool      `json:"pending,omitempty"`
	Protected string    `json:"protected,omitempty"` // computed for display, never persisted
}
type managedPackages map[string]ManagedPackage

const packageFile = "managed-packages.json"

func nativeName(n string) string { return strings.TrimSuffix(n, ":amd64") }
func liveVersion(live map[string]string, n string) string {
	if v := live[n]; v != "" {
		return v
	}
	return live[n+":amd64"]
}
func (m *Engine) managedPackages() (managedPackages, error) {
	records := managedPackages{}
	e := secure.LoadBounded(m.file(packageFile), &records, 4<<20)
	if errors.Is(e, os.ErrNotExist) {
		return records, nil
	}
	if e != nil || records == nil || len(records) > 8192 {
		return nil, errInventory
	}
	for n, r := range records {
		if !installName.MatchString(n) || !slices.Contains([]string{"direct", "dependency", "driver", "system"}, r.Origin) || !packageVersion.MatchString(r.Version) || r.Installed.IsZero() || r.Protected != "" {
			return nil, errInventory
		}
	}
	return records, nil
}

// Write an intent before dpkg is invoked. After an interruption, an
// unconfirmed package is visible, but never eligible for removal.
func (m *Engine) beginInstall(ctx context.Context, job *Report, action []string, list []Package) (managedPackages, error) {
	records, e := m.managedPackages()
	if e != nil {
		return nil, e
	}
	live, e := m.installedPackages(ctx)
	if e != nil {
		return nil, e
	}
	for n := range records {
		if liveVersion(live, n) == "" {
			delete(records, n)
		}
	}
	now := time.Now().UTC()
	for _, c := range list {
		n := nativeName(c.Name)
		if !installName.MatchString(n) {
			continue
		}
		r, known := records[n]
		if !known {
			if c.From != "" || liveVersion(live, n) != "" {
				continue
			}
			r.Installed = now
			switch {
			case job.Kind == "package-apply" && job.Plan != nil && slices.Contains(job.Plan.Selection.Names, n):
				r.Origin = "direct"
			case len(action) > 0 && action[0] == "install" && slices.Contains(action[1:], n):
				r.Origin = "driver"
			case len(action) > 0 && action[0] == "install":
				r.Origin = "dependency"
			default:
				r.Origin = "system"
			}
		} else if r.Version != c.From || r.Pending {
			// An administrator replaced the version, or an earlier write was
			// interrupted. An upgrade must not retroactively grant removal rights.
			continue
		}
		r.Version, r.Pending = c.To, true
		records[n] = r
	}
	if len(records) > 8192 {
		return nil, errInventory
	}
	return records, secure.Save(m.file(packageFile), records)
}
func (m *Engine) finishInstall(ctx context.Context, records managedPackages, list []Package) error {
	live, e := m.installedPackages(ctx)
	if e != nil {
		return e
	}
	for _, c := range list {
		n := nativeName(c.Name)
		if r, ok := records[n]; ok && r.Pending && r.Version == c.To && liveVersion(live, n) == c.To {
			r.Pending = false
			records[n] = r
		}
	}
	return secure.Save(m.file(packageFile), records)
}

func protectedPackage(n, ver, base string, r ManagedPackage, drivers []string) string {
	switch {
	case base != "":
		return "安装镜像中的系统软件包"
	case r.Origin == "system":
		return "操作系统更新引入的依赖"
	case r.Pending || ver != r.Version:
		return "当前版本与已完成的安装记录不符"
	case slices.Contains(drivers, n):
		return "请先取消该驱动的自动安装"
	}
	switch n {
	case "zslm-nas", "zslm-nas-server", "sudo", "passwd", "bash", "coreutils", "util-linux", "mount", "e2fsprogs", "mdadm", "smartmontools", "ca-certificates", "debian-archive-keyring", "network-manager", "nftables", "iproute2", "isc-dhcp-client", "init", "kmod", "udev", "cryptsetup", "sensible-utils", "login", "libc6", "procps", "tzdata", "dbus", "openssh", "shim-signed":
		return "系统运行所需"
	}
	for _, prefix := range []string{"linux-image", "initramfs", "systemd", "openssh-", "grub-", "apt", "dpkg", "libpam", "libnss-", "libsystemd", "cryptsetup-"} {
		if strings.HasPrefix(n, prefix) {
			return "系统启动、登录或软件包管理所需"
		}
	}
	return ""
}

func (m *Engine) annotateInventory(inv *Inventory) error {
	records, e := m.managedPackages()
	if e != nil {
		return e
	}
	if len(records) == 0 {
		return nil
	}
	cfg, e := m.settings()
	if e != nil {
		return e
	}
	inv.Managed = map[string]ManagedPackage{}
	for _, p := range inv.Items {
		n := nativeName(p.Name)
		r, ok := records[n]
		if !ok || p.Version == "" {
			continue
		}
		r.Protected = protectedPackage(n, p.Version, p.Initial, r, cfg.Drivers)
		inv.Managed[p.Name] = r
	}
	return nil
}

// Serialize enabling optional features and the final dependency check in
// the maintenance process. Multiple feature requests can share the gate.
func LockPackageUse(dir string, removing bool) (*os.File, error) {
	f, e := os.OpenFile(filepath.Join(dir, "package-use.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	op := syscall.LOCK_SH
	if removing {
		op = syscall.LOCK_EX
	}
	if e = syscall.Flock(int(f.Fd()), op|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("功能正在切换或组件正在卸载，请稍后重试")
	}
	return f, nil
}

// Read only the fields needed for a veto, without importing the complete
// host or Docker implementations into the maintenance service.
func inspectRecord(file string, v any) error {
	f, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return errInventory
	}
	raw, e := io.ReadAll(io.LimitReader(f, 2<<20+1))
	if e != nil || len(raw) > 2<<20 {
		return errInventory
	}
	return json.Unmarshal(raw, v)
}
func (m *Engine) guardFeatures(ctx context.Context, names []string) error {
	has := func(prefixes ...string) bool {
		for _, n := range names {
			for _, p := range prefixes {
				if strings.HasPrefix(n, p) {
					return true
				}
			}
		}
		return false
	}
	if has("zfs", "libzfs", "libzpool", "libnvpair", "libuutil", "dkms", "linux-headers", "spl-dkms", "libvirt", "qemu", "ovmf", "dnsmasq", "xfsprogs") {
		files, e := os.ReadDir(m.Dir)
		if e != nil {
			return e
		}
		for _, f := range files {
			n := f.Name()
			if !strings.HasSuffix(n, ".json") {
				continue
			}
			if strings.HasPrefix(n, "array-") && has("xfsprogs") {
				var v struct {
					Filesystem string `json:"filesystem"`
				}
				if inspectRecord(m.file(n), &v) != nil || v.Filesystem == "xfs" {
					return errors.New("存在已登记的 XFS 存储池或存储记录无法核对，不能卸载 XFS 工具")
				}
			}
			if strings.HasPrefix(n, "array-") && has("zfs", "libzfs", "libzpool", "libnvpair", "libuutil", "dkms", "linux-headers", "spl-dkms") {
				var v struct {
					Level string `json:"level"`
				}
				if inspectRecord(m.file(n), &v) != nil || v.Level == "" || strings.HasPrefix(v.Level, "zfs") {
					return errors.New("存在已登记的 ZFS 存储池或存储记录无法核对，不能卸载 OpenZFS 及其构建依赖")
				}
			}
			if (strings.HasPrefix(n, "vm-") || strings.HasPrefix(n, "vnet-")) && has("libvirt", "qemu", "ovmf", "dnsmasq") {
				return errors.New("仍有虚拟机或虚拟网络使用这些组件")
			}
		}
	}
	if has("nut-") {
		var p ups.Policy
		if e := secure.LoadBounded(m.file("ups.json"), &p, 16384); !errors.Is(e, os.ErrNotExist) && (e != nil || p.Validate() != nil || p.Mode == "usb") {
			return errors.New("请先停用 USB UPS 监控并核对供电策略")
		}
	}
	if has("docker", "skopeo", "containerd", "runc") {
		var libs struct {
			Active, Removing string
		}
		if e := inspectRecord(m.file("docker-libraries.json"), &libs); !errors.Is(e, os.ErrNotExist) && (e != nil || libs.Active != "" || libs.Removing != "") {
			return errors.New("请先在 Docker 中停用运行库或完成待处理的清理")
		}
		if _, e := os.Lstat(m.path("/run/zslm-nas-docker/ready")); !errors.Is(e, os.ErrNotExist) {
			return errors.New("运行库尚未解除绑定，请在 Docker 中核对")
		}
		var d struct{ Managed, Volumes []json.RawMessage }
		if e := inspectRecord(m.file("docker.json"), &d); !errors.Is(e, os.ErrNotExist) && (e != nil || len(d.Managed)+len(d.Volumes) > 0) {
			return errors.New("Docker 仍有容器或专属卷，或登记信息无法确认")
		}
		if files, e := os.ReadDir(m.path("/var/lib/docker/containers")); !errors.Is(e, os.ErrNotExist) && (e != nil || len(files) > 0) {
			return errors.New("Docker 仍有容器，包含已停止的容器")
		}
	}
	for _, service := range []struct {
		match       bool
		unit, title string
	}{
		{has("samba", "smbclient", "winbind"), "zslm-nas-smb", "SMB"},
		{has("nfs-", "rpcbind"), "zslm-nas-nfs", "NFS"},
		{has("vsftpd", "openssl"), "zslm-nas-ftp", "FTP"},
		{has("docker", "skopeo", "containerd", "runc"), "docker", "Docker"},
	} {
		if !service.match {
			continue
		}
		if proto, ok := strings.CutPrefix(service.unit, "zslm-nas-"); ok {
			if _, e := os.Lstat(m.path(filepath.Join(sharing.Runtime, proto))); !errors.Is(e, os.ErrNotExist) {
				return fmt.Errorf("请先停止 %s 共享并确认目录已释放", service.title)
			}
		}
		active, e := m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", service.unit+".service")
		if e != nil || active != "inactive" && active != "failed" {
			return fmt.Errorf("请先停止 %s 服务并确认已停止", service.title)
		}
	}
	return nil
}
