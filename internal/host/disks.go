package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type node struct {
	PartitionID   string   `json:"partuuid"`
	PartitionName string   `json:"partlabel"`
	Rotational    *bool    `json:"rota"`
	Name          string   `json:"kname"`
	Kind          string   `json:"type"`
	Size          int64    `json:"size"`
	Sector        int      `json:"log-sec"`
	Device        string   `json:"maj:min"`
	Serial        string   `json:"serial"`
	Model         string   `json:"model"`
	WWN           string   `json:"wwn"`
	RO            *bool    `json:"ro"`
	RM            *bool    `json:"rm"`
	FS            string   `json:"fstype"`
	PT            string   `json:"pttype"`
	Mounts        []string `json:"mountpoints"`
	Bus           string   `json:"tran"`
	Children      []node   `json:"children"`
}

func (n node) mounts() []string {
	var list []string
	for _, m := range n.Mounts {
		if m != "" {
			list = append(list, m)
		}
	}
	for _, child := range n.Children {
		list = append(list, child.mounts()...)
	}
	return list
}
func (n node) disk() Disk {
	ata := n.Kind == "disk" && (n.Bus == "ata" || n.Bus == "sata") && strings.HasPrefix(n.Name, "sd") && n.RO != nil && !*n.RO && n.RM != nil && !*n.RM && n.PT == ""
	d := Disk{ATA: ata, Rotational: n.Rotational != nil && *n.Rotational, Name: n.Name, Model: strings.TrimSpace(n.Model), Serial: strings.TrimSpace(n.Serial), WWN: strings.TrimSpace(n.WWN), Size: n.Size, Bus: n.Bus, Device: n.Device, Sector: n.Sector, Mounts: n.mounts(), FSType: n.FS}
	switch {
	case !driveName.MatchString(n.Name) || n.Kind != "disk":
		d.Blocked = "不支持的设备类型"
	case len(d.Mounts) > 0:
		d.Blocked = "已挂载或正在使用"
	case n.RO == nil || *n.RO:
		d.Blocked = "只读或状态未知"
	case n.RM == nil || *n.RM || n.Bus == "usb":
		d.Blocked = "可移动设备"
	case n.PT != "" || n.FS != "" || len(n.Children) > 0:
		d.Blocked = "有分区、数据签名或从属设备"
	case d.Size < 1<<30 || d.Sector != 512 && d.Sector != 4096:
		d.Blocked = "容量或扇区不符合要求"
	case d.Serial == "" && d.WWN == "":
		d.Blocked = "缺少稳定硬件标识"
	}
	d.candidate = n.candidate(d)
	d.reclaimKind = n.reclaimShape(d)
	return d
}

// Reformat accepts only whole data drives and the precise OpenZFS 1+9
// partition layout. An unreadable signature on a recorded disk is allowed,
// unknown partitions, live children, removable or system disks are not.
func (n node) reclaimShape(d Disk) string {
	if n.Kind != "disk" || !driveName.MatchString(d.Name) || !validIdentity(d) || n.RO == nil || *n.RO || n.RM == nil || *n.RM || n.Bus == "usb" || len(d.Mounts) > 0 {
		return ""
	}
	if n.PT == "" && len(n.Children) == 0 {
		switch n.FS {
		case "", "ext4", "xfs", "linux_raid_member", "zfs_member":
			return "whole"
		}
	}
	if n.PT == "" && n.FS == "linux_raid_member" && len(n.Children) == 1 {
		c := n.Children[0]
		if mdName.MatchString(c.Name) && c.PT == "" && len(c.Children) == 0 && (c.FS == "" || blockFormat(c.FS)) {
			return c.Name
		}
	}
	if n.PT == "gpt" && len(n.Children) == 2 {
		a, b := n.Children[0], n.Children[1]
		if a.Name > b.Name {
			a, b = b, a
		}
		first := zfsPartition(n.Name)
		if a.Name == first && b.Name == strings.TrimSuffix(first, "1")+"9" && a.Kind == "part" && b.Kind == "part" && a.PT == "" && b.PT == "" && b.FS == "" && len(a.Children) == 0 && len(b.Children) == 0 {
			if a.FS == "zfs_member" {
				return "zfs"
			}
			if a.FS == "" {
				return "missing-label"
			}
		}
	}
	return ""
}

// Only the three complete layouts produced by our installer are eligible.
// There is deliberately no "ignore partition table" path.
func (n node) candidate(d Disk) string {
	if n.Kind != "disk" || n.RO == nil || *n.RO || n.RM == nil || *n.RM || n.Bus == "usb" || len(d.Mounts) > 0 || !validIdentity(d) || !driveName.MatchString(d.Name) {
		return ""
	}
	switch {
	case n.PT == "" && blockFormat(n.FS) && len(n.Children) == 0:
		return "single"
	case n.PT == "" && n.FS == "linux_raid_member" && len(n.Children) == 1 && mdName.MatchString(n.Children[0].Name) && len(n.Children[0].Children) == 0 && n.Children[0].PT == "":
		return n.Children[0].Name
	case n.PT == "gpt" && len(n.Children) == 2:
		a, b := n.Children[0], n.Children[1]
		if a.Name > b.Name {
			a, b = b, a
		}
		first := zfsPartition(n.Name)
		if a.Name == first && b.Name == strings.TrimSuffix(first, "1")+"9" && a.Kind == "part" && b.Kind == "part" && a.FS == "zfs_member" && b.FS == "" && len(a.Children) == 0 && len(b.Children) == 0 {
			return "zfs"
		}
	}
	return ""
}

func field(file string) string { b, _ := os.ReadFile(file); return strings.TrimSpace(string(b)) }
func diskField(name, key string) string {
	if key == "diskseq" && dataPartName.MatchString(name) {
		return field("/sys/class/block/" + name + "/../diskseq")
	}
	return field(filepath.Join("/sys/class/block", name, key))
}
func empty(dir string) bool { files, e := os.ReadDir(dir); return e == nil && len(files) == 0 }

func readDisks(ctx context.Context, r runner) ([]Disk, error) {
	return diskInventory(ctx, r, false)
}

// Periodic checks must not cause a fallback to libblkid on an idle disk.
// Actions that can alter a disk still do a full inventory and independent
// signature, generation and exclusive-open checks.
func diskInventory(ctx context.Context, r runner, passive bool) ([]Disk, error) {
	args := []string{"--bytes", "--json", "--tree", "--exclude", "7", "--output", "KNAME,TYPE,SIZE,LOG-SEC,MODEL,SERIAL,WWN,RO,RM,ROTA,FSTYPE,PTTYPE,MOUNTPOINTS,TRAN,MAJ:MIN,PARTUUID,PARTLABEL"}
	if passive {
		args = append(args, "--properties-by", "udev,none")
	}
	b, e := r.run(ctx, 15*time.Second, nil, lsblk, args...)
	if e != nil {
		return nil, e
	}
	var data struct {
		Nodes []node `json:"blockdevices"`
	}
	if e = json.Unmarshal(b, &data); e != nil {
		return nil, e
	}
	var out []Disk
	for _, n := range data.Nodes {
		if n.Kind != "disk" {
			continue
		}
		d := n.disk()
		if driveName.MatchString(n.Name) || mmcParent.MatchString(n.Name) {
			d.Sequence = diskField(n.Name, "diskseq")
			if d.Blocked == "" {
				switch {
				case !digits.MatchString(d.Sequence) || n.Device != diskField(n.Name, "dev"):
					d.Blocked = "不能验证设备代次或编号"
				case !empty("/sys/class/block/" + n.Name + "/holders"):
					d.Blocked = "设备被占用或无法确认状态"
				}
			}
		}
		out = append(out, d)
		if part, ok := reservedPartition(n, d); ok {
			out = append(out, part)
		}
	}
	for i := range out {
		for j := range out {
			if i == j {
				continue
			}
			a, b := out[i], out[j]
			if a.WWN != "" && a.WWN == b.WWN || a.Serial != "" && a.Serial == b.Serial {
				out[i].Blocked = "有重复的硬件标识"
			}
		}
	}
	return out, nil
}

func readArrays() []Array {
	names, _ := filepath.Glob("/sys/block/md[0-9]*")
	var out []Array
	for _, dir := range names {
		name := filepath.Base(dir)
		if !mdName.MatchString(name) {
			continue
		}
		md := func(key string) string { return field(filepath.Join(dir, "md", key)) }
		a := Array{Device: name, Level: md("level"), UUID: md("uuid"), State: md("array_state"), Sync: md("sync_action"), Progress: md("sync_completed")}
		if n, err := strconv.ParseUint(md("mismatch_cnt"), 10, 64); err == nil {
			a.Mismatch = &n
		}
		if n, e := strconv.Atoi(md("degraded")); e == nil {
			a.Degraded = n
		} else {
			a.Degraded = -1
		}
		n, _ := strconv.ParseInt(field(filepath.Join(dir, "size")), 10, 64)
		a.Size = n * 512
		slaves, _ := os.ReadDir(filepath.Join(dir, "slaves"))
		for _, s := range slaves {
			a.Disks = append(a.Disks, s.Name())
		}
		sort.Strings(a.Disks)
		normalizeStripe(&a, md("raid_disks"))
		out = append(out, a)
	}
	return out
}

// RAID0 does not expose the redundancy sysfs group (sync_action,
// degraded, mismatch_cnt). Only normalize a complete, active stripe.
func normalizeStripe(a *Array, count string) {
	if a.Level != "raid0" || !a.OnlineState() || len(a.Disks) < 2 || strconv.Itoa(len(a.Disks)) != count || a.Size <= 0 {
		return
	}
	if a.Degraded == -1 && a.Sync == "" {
		a.Degraded = 0
		a.Sync = "idle"
	}
}
func noSignatures(ctx context.Context, r runner, dev string) error {
	raw, e := r.run(ctx, 15*time.Second, nil, wipefs, "--no-act", "--json", "--output", "TYPE,OFFSET", dev)
	if e != nil {
		return e
	}
	var sig struct {
		Signatures []struct {
			Type   string
			Offset string
		} `json:"signatures"`
	}
	if json.Unmarshal(raw, &sig) != nil || sig.Signatures == nil {
		return errors.New("无法确认磁盘签名为空")
	}
	if len(sig.Signatures) > 0 {
		s := sig.Signatures[0]
		return fmt.Errorf("磁盘仍有签名 %q，偏移 %q，请检查磁盘状态", s.Type, s.Offset)
	}
	return nil
}

// Absence of signatures cannot establish that a disk has never held data.
// Sample the edges and interior as an additional conservative refusal rule.
func sampleBlank(f *os.File, size int64) error {
	_, err := sampleDrive(f, size, true)
	return err
}

func sampleDrive(f *os.File, size int64, blank bool) (string, error) {
	hash := sha256.New()
	const block = int64(1 << 20)
	data := make([]byte, block)
	zero := make([]byte, block)
	for i := int64(0); i <= 16; i++ {
		offset := (size - block) / 16 * i
		offset = offset / 4096 * 4096
		if i == 16 {
			offset = size - block
		}
		if _, e := f.ReadAt(data, offset); e != nil {
			return "", e
		}
		if blank && !bytes.Equal(data, zero) {
			return "", errors.New("抽样区域包含非零数据，拒绝初始化")
		}
		hash.Write(data)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
func (m *Machine) checkDrive(ctx context.Context, d Disk) error {
	if !dataDevice(d) {
		return errPlan
	}
	dev := "/dev/" + d.Name
	if e := noSignatures(ctx, m.r, dev); e != nil {
		return e
	}
	f, err := openDrive(d, syscall.O_EXCL)
	if err != nil {
		return err
	}
	defer f.Close()
	if proof, ok := m.releaseProof(d); ok {
		sample, e := sampleDrive(f, d.Size, false)
		if e != nil || sample != proof || !generationUnchanged([]Disk{d}) {
			return errors.New("已释放盘的抽样内容或设备身份发生变化，拒绝复用")
		}
		return nil
	}
	if d.DataPartition != "" {
		// The entire disk, including this newly reserved partition, was
		// explicitly released in the installer. Old payload bytes may remain.
		if !partitionLive(d) {
			return errIdentity
		}
		return nil
	}
	return sampleBlank(f, d.Size)
}

// Pin and verify the specific block device across a bounded hardware operation.
func openDrive(d Disk, flags int) (*os.File, error) {
	if !dataDevice(d) || !generationUnchanged([]Disk{d}) {
		return nil, errPlan
	}
	dev := "/dev/" + d.Name
	fd, e := syscall.Open(dev, syscall.O_RDONLY|flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), dev)
	info, e := f.Stat()
	if e != nil || info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice != 0 {
		f.Close()
		return nil, errPlan
	}
	var seq uint64
	// BLKGETDISKSEQ, <linux/fs.h>. Check the actual open device, not just sysfs.
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), 0x80081280, uintptr(unsafe.Pointer(&seq)))
	if errno != 0 || strconv.FormatUint(seq, 10) != d.Sequence || diskField(d.Name, "dev") != d.Device {
		f.Close()
		return nil, errPlan
	}
	return f, nil
}

func smart(ctx context.Context, r runner, name string) (Reply, error) {
	if !driveName.MatchString(name) {
		return Reply{}, errors.New("无效的物理磁盘名称")
	}
	disks, e := readDisks(ctx, r)
	if e != nil {
		return Reply{}, e
	}
	for _, d := range disks {
		if d.Name == name {
			data, e := r.run(ctx, 20*time.Second, nil, smartctl, "-a", "/dev/"+name)
			var exit *exec.ExitError
			if e != nil && (!errors.As(e, &exit) || exit.ExitCode()&3 != 0) {
				return Reply{}, e
			}
			return Reply{Text: string(data)}, nil
		}
	}
	return Reply{}, fmt.Errorf("磁盘 %s 不存在", name)
}
