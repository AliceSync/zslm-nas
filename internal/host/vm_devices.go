package host

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"
)

const (
	uefiCode     = "/usr/share/OVMF/OVMF_CODE_4M.fd"
	uefiTemplate = "/usr/share/OVMF/OVMF_VARS_4M.fd"
)

func firmwareReady() bool {
	for _, file := range []string{uefiCode, uefiTemplate} {
		st, err := os.Lstat(file)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() < 65536 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
	}
	return true
}
func (v VM) nvram() string { return "/var/lib/libvirt/qemu/nvram/zslmnas-" + v.UUID + "_VARS.fd" }

// Each component is either a directory or a basename. The agent supplies
// the extension. No component can impersonate boot.iso or a backing file.
func validImage(p string) bool {
	if p == "" {
		return true
	}
	if len(p) > 256 || strings.Count(p, "/") > 4 {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" || len(s) > 80 || strings.TrimSpace(s) != s {
			return false
		}
		for _, r := range s {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '_' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (v VM) topology() (int, int, int) {
	s, t := cmp.Or(v.Sockets, 1), cmp.Or(v.Threads, 1)
	return s, v.CPUs / s / t, t
}
func validDevices(v VM) error {
	s, c, t := v.topology()
	if s < 1 || s > 8 || (t != 1 && t != 2) || c < 1 || s*c*t != v.CPUs {
		return errors.New("vCPU 数量必须为插槽数与每核线程数乘积的整数倍")
	}
	if !slices.Contains([]string{"", "bios", "uefi"}, v.Firmware) || !slices.Contains([]string{"", "disk", "cdrom", "network"}, v.Boot) ||
		!slices.Contains([]string{"", "utc", "localtime"}, v.Clock) || !slices.Contains([]string{"", "default", "none", "qemu-xhci"}, v.USB) {
		return errors.New("启动顺序、固件、时钟或 USB 控制器选项无效")
	}
	if v.Boot == "network" && !v.Network {
		return errors.New("网络启动需要连接网卡")
	}
	if v.Tablet && v.USB == "none" {
		return errors.New("使用数位板时需要启用 USB 控制器")
	}
	paths := map[string]bool{}
	for _, d := range v.Disks {
		if !validImage(d.Image) {
			return errors.New("磁盘路径仅允许最多四级子目录和文件名，可用中英文、数字、空格、短横线与下划线，无需扩展名")
		}
		name := path.Join(d.Pool, path.Dir(d.Image), v.diskName(d))
		if paths[name] {
			return errors.New("同一位置的虚拟磁盘文件名重复")
		}
		paths[name] = true
		if !slices.Contains([]string{"", "threads", "native", "io_uring"}, d.IO) || d.LimitMiB < 0 || d.LimitMiB > 16384 {
			return errors.New("磁盘 I/O 模式或限速超出范围")
		}
		if d.IO == "native" && d.Cache != "none" && d.Cache != "directsync" {
			return errors.New("原生异步 I/O 需要直通或同步直写缓存")
		}
		if d.Discard && (d.Format != "qcow2" || d.ReadOnly) {
			return errors.New("仅可在可写的 QCOW2 硬盘上开启空间回收")
		}
		if d.ReadOnly && (d.Slot == 1 || d.Bus == "sata") {
			return errors.New("只读数据盘需要 VirtIO 或 SCSI 总线")
		}
	}
	return nil
}

// Only validated enumerations, numeric limits and escaped managed paths are
// serialized. User supplied XML fragments or QEMU flags are never accepted.
func (v VM) writeDevices(b *strings.Builder) {
	b.WriteString(`<os><type arch="x86_64" machine="q35">hvm</type>`)
	if v.Firmware == "uefi" {
		fmt.Fprintf(b, `<loader readonly="yes" type="pflash">%s</loader><nvram template="%s">%s</nvram>`, uefiCode, uefiTemplate, v.nvram())
	}
	first := "hd"
	if v.Boot == "network" {
		first = "network"
	} else if v.Boot == "cdrom" && v.ISO {
		first = "cdrom"
	}
	fmt.Fprintf(b, `<boot dev="%s"/>`, first)
	if first != "hd" {
		b.WriteString(`<boot dev="hd"/>`)
	}
	if first != "cdrom" && v.ISO {
		b.WriteString(`<boot dev="cdrom"/>`)
	}
	fmt.Fprintf(b, `<bootmenu enable="yes" timeout="3000"/></os>
 <features><acpi/><apic/></features><clock offset="%s"/>
 <on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>`, cmp.Or(v.Clock, "utc"))
	b.WriteString("<cpu")
	if v.CPUModel != "default" {
		fmt.Fprintf(b, ` mode="%s"`, v.CPUModel)
	}
	s, c, t := v.topology()
	fmt.Fprintf(b, `><topology sockets="%d" cores="%d" threads="%d"/></cpu><devices>`, s, c, t)
	if v.USB != "" && v.USB != "default" {
		fmt.Fprintf(b, `<controller type="usb" model="%s"/>`, v.USB)
	}
	if v.Agent {
		b.WriteString(`<channel type="unix"><target type="virtio" name="org.qemu.guest_agent.0"/></channel>`)
	}
	if v.Serial {
		b.WriteString(`<serial type="pty"><target port="0"/></serial>`)
	}
}
func (v VM) writeDrive(b *strings.Builder, d VMDisk, image, target string) {
	fmt.Fprintf(b, `<disk type="file" device="disk"><driver name="qemu" type="%s" cache="%s" error_policy="stop"`, d.Format, d.Cache)
	if d.IO != "" {
		fmt.Fprintf(b, ` io="%s"`, d.IO)
	}
	if d.Discard {
		b.WriteString(` discard="unmap"`)
	}
	fmt.Fprintf(b, `/><source file="%s"/><backingStore/><target dev="%s" bus="%s"/><serial>zslm-%s-%02d</serial>`,
		escapeXML(filepath.Clean(image)), target, d.Bus, v.UUID[:8], d.Slot)
	if d.ReadOnly {
		b.WriteString("<readonly/>")
	}
	if d.LimitMiB > 0 {
		fmt.Fprintf(b, `<iotune><total_bytes_sec>%d</total_bytes_sec></iotune>`, int64(d.LimitMiB)<<20)
	}
	b.WriteString("</disk>")
}
