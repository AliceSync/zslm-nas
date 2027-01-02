package host

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
)

const maxGuestDisks = 8

func validVM(v VM) error {
	if !model.Name(v.Name) || v.CPUs < 1 || v.CPUs > 32 || v.Memory < 512 || v.Memory > 131072 || v.SHA256 != "" && !hashPattern.MatchString(v.SHA256) {
		return errors.New("请检查虚拟机名称、CPU 和内存配置")
	}
	if !slices.Contains([]string{"virtio", "e1000e", "rtl8139"}, v.NIC) || !slices.Contains([]string{"vga", "virtio", "qxl"}, v.Video) || !slices.Contains([]string{"default", "host-model", "host-passthrough"}, v.CPUModel) || v.CPUModel != "default" && v.Engine != "kvm" {
		return errors.New("不支持的虚拟硬件驱动或 CPU 模式")
	}
	if len(v.Disks) < 1 || len(v.Disks) > maxGuestDisks {
		return errors.New("每台虚拟机可配置 1 至 8 块磁盘")
	}
	if err := v.validLinks(); err != nil {
		return err
	}
	if err := validDevices(v); err != nil {
		return err
	}
	sata, previous := 0, 0
	for i, d := range v.Disks {
		if d.Slot <= previous || d.Slot > maxGuestDisks || d.Pool == "local" || !model.Name(d.Pool) || d.Size < 1 || d.Size > 4096 || i == 0 && (d.Slot != 1 || d.Size < 4 || d.Detached) {
			return errors.New("系统盘不可断开且至少 4 GiB，每块硬盘上限 4096 GiB")
		}
		if !slices.Contains([]string{"raw", "qcow2"}, d.Format) || !slices.Contains([]string{"virtio", "sata", "scsi"}, d.Bus) || !slices.Contains([]string{"none", "writethrough", "writeback", "directsync"}, d.Cache) {
			return errors.New("磁盘格式、总线或缓存模式无效")
		}
		previous = d.Slot
		if d.Bus == "sata" && !d.Detached {
			sata++
		}
	}
	if sata > 5 {
		return errors.New("SATA 需为光驱预留一个端口，最多连接 5 块 SATA 磁盘")
	}
	return nil
}

func nextDiskSlot(disks []VMDisk) int {
	for i := 1; i <= maxGuestDisks; i++ {
		if !slices.ContainsFunc(disks, func(d VMDisk) bool { return d.Slot == i }) {
			return i
		}
	}
	return 0
}

// Server-owned identity, storage paths and medium size are never set by
// the edit form. A missing slot cannot be interpreted as deletion.
func (v VM) configure(input VM, initial bool) (VM, []int, error) {
	next := v
	if initial {
		next.Name = input.Name
		next.ISO = true
		next.ISOSize = input.ISOSize
		next.SHA256 = "" // owned by the agent after reading back the private copy
		next.UUID = newID()
	} else if input.Name != v.Name || input.UUID != v.UUID || input.Revision != v.Revision {
		return VM{}, nil, errors.New("虚拟机配置已变化，请刷新后再编辑")
	} else {
		next.ISO = input.ISO
	}
	if !initial && input.Firmware != v.Firmware {
		return VM{}, nil, errors.New("已安装虚拟机不能切换固件类型")
	}
	next.Firmware = input.Firmware
	next.Sockets, next.Threads = input.Sockets, input.Threads
	next.Boot, next.Clock, next.USB = input.Boot, input.Clock, input.USB
	next.Agent, next.Serial = input.Agent, input.Serial
	next.CPUs = input.CPUs
	next.Memory = input.Memory
	next.Network = input.Network
	next.Link = input.Link
	next.ExtraNICs = slices.Clone(input.ExtraNICs)
	next.Forwards = slices.Clone(input.Forwards)
	next.NIC = input.NIC
	next.Video = input.Video
	next.CPUModel = input.CPUModel
	next.Tablet = input.Tablet
	next.Balloon = input.Balloon
	next.RNG = input.RNG
	next.Disks = slices.Clone(v.Disks)
	next.Revision++
	if next.NIC == "" {
		next.NIC = "virtio"
	}
	if next.Video == "" {
		next.Video = "vga"
	}
	if next.CPUModel == "" {
		next.CPUModel = "default"
	}
	if len(input.Disks) < 1 || len(input.Disks) > maxGuestDisks {
		return VM{}, nil, errors.New("请配置 1 至 8 块磁盘")
	}
	var added []int
	seen := make(map[int]bool)
	for _, d := range input.Disks {
		if d.Bus == "" {
			d.Bus = "virtio"
		}
		if d.Cache == "" {
			d.Cache = "none"
		}
		if d.Pool == "" {
			return VM{}, nil, errNoAppPool
		}
		if d.Format == "" {
			d.Format = "raw"
		}
		if d.Slot == 0 {
			if d.Detached || d.FSID != "" || d.Registration != "" {
				return VM{}, nil, errors.New("新磁盘不能带入既有磁盘标识")
			}
			d.Slot = nextDiskSlot(next.Disks)
			if d.Slot == 0 {
				return VM{}, nil, errors.New("没有空闲磁盘槽位")
			}
			next.Disks = append(next.Disks, d)
			added = append(added, d.Slot)
			continue
		}
		idx := slices.IndexFunc(v.Disks, func(a VMDisk) bool { return a.Slot == d.Slot })
		if idx < 0 || seen[d.Slot] {
			return VM{}, nil, errors.New("磁盘编号无效或重复")
		}
		old := v.Disks[idx]
		if old.Size != d.Size || old.Format != d.Format || old.Pool != d.Pool || old.Image != d.Image || d.FSID != "" && old.FSID != d.FSID || d.Registration != "" && old.Registration != d.Registration {
			return VM{}, nil, errors.New("已创建的磁盘不能直接更改容量、格式或所在路径")
		}
		old.IO, old.Discard, old.LimitMiB, old.ReadOnly = d.IO, d.Discard, d.LimitMiB, d.ReadOnly
		old.Bus, old.Cache, old.Detached = d.Bus, d.Cache, d.Detached
		next.Disks[idx] = old
		seen[d.Slot] = true
	}
	if len(seen) != len(v.Disks) {
		return VM{}, nil, errors.New("请先断开磁盘，镜像删除须单独确认")
	}
	slices.SortFunc(next.Disks, func(a, b VMDisk) int { return a.Slot - b.Slot })
	return next, added, validVM(next)
}

func (v VM) dropDisk(r Request) (VM, VMDisk, error) {
	idx := slices.IndexFunc(v.Disks, func(d VMDisk) bool { return d.Slot == r.Slot })
	if r.Revision != v.Revision || r.Token != v.UUID || idx <= 0 || !v.Disks[idx].Detached || r.Confirm != fmt.Sprintf("DELETE %s/%d", v.Name, r.Slot) {
		return VM{}, VMDisk{}, errors.New("请核对虚拟机身份、磁盘编号与确认短语，且仅可删除已断开的数据盘")
	}
	d := v.Disks[idx]
	v.Disks = slices.Delete(slices.Clone(v.Disks), idx, idx+1)
	v.Revision++
	return v, d, validVM(v)
}

func (v VM) diskName(d VMDisk) string {
	if d.Image != "" {
		return filepath.Base(d.Image) + "." + d.Format
	}
	return fmt.Sprintf("disk-%02d.%s", d.Slot, d.Format)
}

// The first drive is mandatory and its pool is immutable. This also pins
// the private ISO when the optical drive has been ejected.
func (v VM) mediaDir(volumes string) string {
	return filepath.Join(volumes, v.Disks[0].Pool, "system", "vm", v.UUID)
}
func (v VM) diskDir(d VMDisk, local, volumes string) string {
	return filepath.Join(v.diskBase(d, local, volumes), filepath.Dir(d.Image))
}
func (v VM) diskBase(d VMDisk, local, volumes string) string {
	if len(v.Disks) > 0 && d.Pool == v.Disks[0].Pool {
		return local
	}
	return filepath.Join(volumes, d.Pool, "system", "vm", v.UUID)
}
func escapeXML(str string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(str))
	return b.String()
}

func guestMAC(id string) string {
	return "52:54:00:" + id[:2] + ":" + id[2:4] + ":" + id[4:6]
}

// Only enums and bounded numbers reach the XML. Stable serials and the
// generated NIC MAC survive drive detachment and hardware reconfiguration.
func domainXML(v VM, dir, volumes string) (string, error) {
	if validVM(v) != nil || !uuid.MatchString(v.UUID) || (v.Engine != "kvm" && v.Engine != "qemu") {
		return "", errors.New("虚拟机硬件参数错误")
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<domain type="%s"><name>zslmnas-%s</name><uuid>%s</uuid>
 <memory unit="MiB">%d</memory><vcpu>%d</vcpu>
 `, v.Engine, v.Name, v.UUID, v.Memory, v.CPUs)
	v.writeDevices(&b)
	if slices.ContainsFunc(v.Disks, func(d VMDisk) bool { return d.Bus == "scsi" && !d.Detached }) {
		b.WriteString(`<controller type="scsi" model="virtio-scsi" index="0"/>`)
	}
	sata := 1
	for _, d := range v.Disks {
		if d.Detached {
			continue
		}
		target := "vd" + string(rune('a'+d.Slot-1))
		switch d.Bus {
		case "sata":
			target = "sd" + string(rune('a'+sata))
			sata++
		case "scsi":
			target = "sd" + string(rune('f'+d.Slot))
		}
		image := filepath.Join(v.diskDir(d, dir, volumes), v.diskName(d))
		v.writeDrive(&b, d, image, target)
	}
	b.WriteString(`<disk type="file" device="cdrom"><driver name="qemu" type="raw"/>`)
	if v.ISO {
		fmt.Fprintf(&b, `<source file="%s/boot.iso"/>`, escapeXML(dir))
	}
	b.WriteString(`<target dev="sda" bus="sata"/><readonly/></disk>`)
	v.writeLinks(&b)
	if v.Tablet {
		b.WriteString(`<input type="tablet" bus="usb"/>`)
	}
	if v.RNG {
		b.WriteString(`<rng model="virtio"><backend model="random">/dev/urandom</backend></rng>`)
	}
	balloon := "none"
	if v.Balloon {
		balloon = "virtio"
	}
	fmt.Fprintf(&b, `<graphics type="vnc"><listen type="socket"/></graphics><video><model type="%s" heads="1"/></video><memballoon model="%s"/></devices></domain>`, v.Video, balloon)
	return b.String(), nil
}

// Never edit, start or remove a guest if an external libvirt change has
// pointed any device at a different image (including a snapshot chain).
func (m *Machine) validateSources(ctx context.Context, v VM) error {
	text, e := m.virsh(ctx, "dumpxml", v.UUID, "--inactive")
	if e != nil {
		return e
	}
	return verifySources(v, text, v.mediaDir(m.volumes), m.volumes)
}
func verifySources(v VM, text, local, volumes string) error {
	var doc struct {
		OS struct {
			Loader string `xml:"loader"`
			NVRAM  struct {
				Body     string `xml:",chardata"`
				Source   string `xml:"source"`
				Template string `xml:"template,attr"`
			} `xml:"nvram"`
		} `xml:"os"`
		ID    string   `xml:"uuid"`
		Name  string   `xml:"name"`
		NICs  []nicXML `xml:"devices>interface"`
		Disks []struct {
			Device string `xml:"device,attr"`
			Type   string `xml:"type,attr"`
			Source struct {
				File string `xml:"file,attr"`
			} `xml:"source"`
			Driver struct {
				Type string `xml:"type,attr"`
			} `xml:"driver"`
			Backing struct {
				Type string `xml:"type,attr"`
			} `xml:"backingStore"`
			Target struct {
				Bus string `xml:"bus,attr"`
			} `xml:"target"`
		} `xml:"devices>disk"`
	}
	mismatch := errors.New("libvirt 磁盘来源与保存的硬件信息不一致，请核对快照或外部改动")
	if xml.Unmarshal([]byte(text), &doc) != nil || doc.ID != v.UUID || doc.Name != "zslmnas-"+v.Name {
		return mismatch
	}
	if v.Firmware == "uefi" {
		if doc.OS.Loader != uefiCode || doc.OS.NVRAM.Body != v.nvram() || doc.OS.NVRAM.Template != uefiTemplate {
			return mismatch
		}
	} else if doc.OS.Loader != "" || doc.OS.NVRAM.Body != "" || doc.OS.NVRAM.Template != "" {
		return mismatch
	}
	if !v.verifyLinks(doc.NICs) {
		return errors.New("libvirt 网卡、地址或网络来源与已保存配置不一致，请先核对主机配置")
	}
	expected := map[string]VMDisk{}
	for _, d := range v.Disks {
		if !d.Detached {
			expected[filepath.Join(v.diskDir(d, local, volumes), v.diskName(d))] = d
		}
	}
	cd := ""
	if v.ISO {
		cd = filepath.Join(local, "boot.iso")
	}
	seenCD := false
	for _, disk := range doc.Disks {
		p := disk.Source.File
		if disk.Type != "file" || disk.Backing.Type != "" {
			return mismatch
		}
		if disk.Device == "cdrom" && p == cd && !seenCD {
			seenCD = true
			continue
		}
		d, ok := expected[p]
		if !ok || disk.Device != "disk" || d.Bus != disk.Target.Bus || d.Format != disk.Driver.Type {
			return mismatch
		}
		delete(expected, p)
	}
	if !seenCD || len(expected) != 0 {
		return mismatch
	}
	return nil
}
