package host

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const partitionRecord = "/etc/zslm-nas/data-partition"

var mmcParent = regexp.MustCompile("^mmcblk[0-9]+$")
var dataPartName = regexp.MustCompile("^(?:(?:sd|vd|xvd)[a-z]+|(?:nvme[0-9]+n[0-9]+|mmcblk[0-9]+)p)4$")
var dataPartID = regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")

func dataDevice(d Disk) bool {
	if d.DataPartition == "" {
		return driveName.MatchString(d.Name)
	}
	return dataPartName.MatchString(d.Name) && dataPartID.MatchString(d.DataPartition) && d.Serial == "PARTUUID="+d.DataPartition
}

func rootNumber() string {
	var st syscall.Stat_t
	if syscall.Stat("/", &st) != nil {
		return ""
	}
	dev := uint64(st.Dev)
	return fmt.Sprintf("%d:%d", (dev>>8)&0xfff|(dev>>32)&0xfffff000, dev&255|(dev>>12)&0xffffff00)
}

// A label, a partition number or a client-provided path alone can never
// authorize formatting. GPT UUID, live root and kernel geometry must agree.
func partitionLive(d Disk) bool {
	if !dataDevice(d) || d.DataPartition == "" || field(partitionRecord) != d.DataPartition {
		return false
	}
	target, e := filepath.EvalSymlinks("/dev/disk/by-partuuid/" + d.DataPartition)
	if e != nil || target != "/dev/"+d.Name {
		return false
	}
	sibling := strings.TrimSuffix(d.Name, "4") + "3"
	if diskField(sibling, "dev") != rootNumber() || diskField(sibling, "partition") != "3" || diskField(d.Name, "partition") != "4" {
		return false
	}
	rootPath, e := filepath.EvalSymlinks("/sys/class/block/" + sibling)
	if e != nil {
		return false
	}
	dataPath, e := filepath.EvalSymlinks("/sys/class/block/" + d.Name)
	if e != nil || filepath.Dir(rootPath) != filepath.Dir(dataPath) {
		return false
	}
	read := func(name, k string) int64 {
		v, err := strconv.ParseInt(diskField(name, k), 10, 64)
		if err != nil {
			return 0
		}
		return v
	}
	start, length, offset := read(sibling, "start"), read(sibling, "size"), read(d.Name, "start")
	return start > 0 && length > 0 && offset > start && offset-start >= length && d.Size >= 1<<30 && d.Size%512 == 0 && read(d.Name, "size") == d.Size/512
}

func partitionCandidate(n node, parent Disk, id, root string) (Disk, bool) {
	if !dataPartID.MatchString(id) || !deviceNumber.MatchString(root) || root == n.Device || n.Name != parent.Name || len(n.Children) != 4 || n.PT != "gpt" || n.Kind != "disk" || n.RO == nil || *n.RO || n.RM == nil || *n.RM || n.Bus == "usb" || !digits.MatchString(parent.Sequence) {
		return Disk{}, false
	}
	prefix := n.Name
	if mmcParent.MatchString(prefix) || strings.HasPrefix(prefix, "nvme") {
		prefix += "p"
	}
	if !dataPartName.MatchString(prefix+"4") || parent.Sector != 512 && parent.Sector != 4096 {
		return Disk{}, false
	}
	seen := map[string]bool{n.Device: true}
	parts := make(map[string]node)
	for _, c := range n.Children {
		if c.Kind != "part" || !deviceNumber.MatchString(c.Device) || seen[c.Device] || (c.PartitionID == id) != (c.Name == prefix+"4") {
			return Disk{}, false
		}
		seen[c.Device] = true
		parts[c.Name] = c
	}
	sys := parts[prefix+"3"]
	if parts[prefix+"1"].Name == "" || parts[prefix+"2"].Name == "" || sys.Device != root || sys.FS != "ext4" || !slices.Contains(sys.Mounts, "/") {
		return Disk{}, false
	}
	part := parts[prefix+"4"]
	if part.PartitionName != "ZSLMNAS_DATA" || part.RO == nil || *part.RO || len(part.Children) != 0 || part.Size < 1<<30 || part.PT != "" && part.PT != "gpt" || part.FS != "" && !blockFormat(part.FS) {
		return Disk{}, false
	}
	d := Disk{DataPartition: id, Name: part.Name, Size: part.Size, Sector: parent.Sector, Device: part.Device, Sequence: parent.Sequence, Bus: parent.Bus, Serial: "PARTUUID=" + id, Model: "系统盘预留数据分区 · " + n.Name, FSType: part.FS, Mounts: part.mounts()}
	if len(d.Mounts) > 0 {
		d.Blocked = "已挂载或正在使用"
	} else if part.FS != "" {
		d.Blocked = "已有文件系统"
		d.candidate = "single"
		d.reclaimKind = "whole"
	}
	return d, true
}
func reservedPartition(n node, parent Disk) (Disk, bool) {
	if !slices.Contains(parent.Mounts, "/") {
		return Disk{}, false
	}
	d, ok := partitionCandidate(n, parent, field(partitionRecord), rootNumber())
	if !ok || !partitionLive(d) || !empty("/sys/class/block/"+d.Name+"/holders") {
		return Disk{}, false
	}
	return d, true
}
