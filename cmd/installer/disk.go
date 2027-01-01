//go:build linux && amd64

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const minDisk = 16 << 30
const poolMember = "阵列或存储池成员"

var (
	diskName   = regexp.MustCompile(`^(?:sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$`)
	majorMinor = regexp.MustCompile(`^[0-9]+:[0-9]+$`)
	errChanged = errors.New("磁盘已变更或正在使用，请重新检查")
)

type block struct {
	Name, Type, Serial, Model, WWN, Tran, FSType string
	UUID, PartUUID, Label                        string
	Size                                         uint64
	Sector                                       int    `json:"log-sec"`
	Number                                       string `json:"maj:min"`
	Seq                                          uint64 `json:"disk-seq"`
	RO, RM                                       bool
	Mountpoints                                  []string
	Children                                     []block
}

type disk struct {
	block
	Blocked         string
	memberConfirmed bool
	systemGiB       uint64
}

func (b block) path() string { return "/dev/" + b.Name }

func (b block) part(i int) string {
	sep := ""
	if n := b.Name[len(b.Name)-1]; n >= '0' && n <= '9' {
		sep = "p"
	}
	return fmt.Sprintf("%s%s%d", b.path(), sep, i)
}

func (b block) title() string {
	return fmt.Sprintf("%s    %.1f GiB    %s", b.path(), float64(b.Size)/(1<<30), strings.TrimSpace(b.Model))
}

func (b block) info() string {
	id := strings.TrimSpace(b.Serial)
	if id == "" {
		id = b.WWN
	}
	if id == "" {
		id = "无序列号"
	}
	return fmt.Sprintf("%s    %d 个分区    %s", id, len(b.Children), strings.ToUpper(b.Tran))
}

func (b block) occupied(source string, holders func(string) bool) bool {
	if b.Number == source || b.RO || holders(b.Name) {
		return true
	}
	for _, m := range b.Mountpoints {
		if m != "" {
			return true
		}
	}
	for _, p := range b.Children {
		if p.Type != "part" || p.occupied(source, holders) {
			return true
		}
	}
	return false
}

// The live system deliberately suppresses MD auto-assembly. An inactive
// array member can therefore have no holder and still contain shared data.
func (b block) member() bool {
	if strings.HasSuffix(strings.ToLower(b.FSType), "_member") {
		return true
	}
	for _, p := range b.Children {
		if p.member() {
			return true
		}
	}
	return false
}

func eligibility(b block, source string, holders func(string) bool) string {
	switch {
	case !majorMinor.MatchString(source) || b.Number == source:
		return "安装介质"
	case !diskName.MatchString(b.Name) || b.Type != "disk" || b.Seq == 0 || !majorMinor.MatchString(b.Number):
		return "无法核实设备身份"
	case b.RO:
		return "只读"
	case b.RM || b.Tran == "usb":
		return "移动设备或 USB"
	case b.Sector != 512 && b.Sector != 4096:
		return "不支持的扇区"
	case b.Size < minDisk:
		return "小于 16 GiB"
	case b.occupied(source, holders):
		return "已挂载或正在使用"
	case b.member():
		return poolMember
	}
	return ""
}

func hasHolders(name string) bool {
	if strings.ContainsAny(name, "/.\x00") || name == "" {
		return true
	}
	entries, err := os.ReadDir("/sys/class/block/" + name + "/holders")
	return err != nil || len(entries) > 0
}

func disks(source string) ([]disk, error) {
	out, err := run(12*time.Second, "", "lsblk", "--json", "--bytes", "--tree", "--output",
		"NAME,TYPE,SIZE,RO,RM,LOG-SEC,TRAN,SERIAL,MODEL,WWN,MAJ:MIN,DISK-SEQ,MOUNTPOINTS,FSTYPE,UUID,PARTUUID,LABEL")
	if err != nil {
		return nil, err
	}
	var table struct{ Blockdevices []block }
	if err = json.Unmarshal(out, &table); err != nil {
		return nil, errors.New("无法解析磁盘列表")
	}
	var list []disk
	for _, b := range table.Blockdevices {
		if b.Type != "disk" || strings.HasPrefix(b.Name, "ram") || strings.HasPrefix(b.Name, "zram") {
			continue
		}
		list = append(list, disk{block: b, Blocked: eligibility(b, source, hasHolders)})
	}
	sort.Slice(list, func(i, j int) bool {
		if (list[i].Blocked == "") != (list[j].Blocked == "") {
			return list[i].Blocked == ""
		}
		return list[i].Name < list[j].Name
	})
	return list, nil
}

func (d disk) available(allowMembers bool) bool {
	if d.member() {
		return allowMembers && d.Blocked == poolMember
	}
	return d.Blocked == ""
}

func verifySelection(picked disk, typed string, fresh []disk) error {
	if !picked.available(picked.memberConfirmed) || !diskName.MatchString(picked.Name) || typed != picked.Name {
		return errChanged
	}
	for _, d := range fresh {
		if d.Blocked == picked.Blocked && d.available(picked.memberConfirmed) && reflect.DeepEqual(d.block, picked.block) {
			return nil
		}
	}
	return errChanged
}

// Linux encodes device numbers in dev_t, not as a textual partition name.
func number(dev uint64) string {
	return fmt.Sprintf("%d:%d", (dev>>8)&0xfff|(dev>>32)&0xfffff000, dev&255|(dev>>12)&0xffffff00)
}

func ioctl(fd uintptr, op uintptr, ptr unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, op, uintptr(ptr))
	if errno != 0 {
		return errno
	}
	return nil
}

// BLKGETDISKSEQ changes when a drive is replaced, even if the new drive
// receives the same kernel name and has no serial number.
func (d disk) check(path string, exclusive bool) error {
	return d.block.checkSize(path, exclusive, d.systemGiB)
}
func (b block) check(path string, exclusive bool) error { return b.checkSize(path, exclusive, 0) }
func (b block) checkSize(path string, exclusive bool, systemGiB uint64) error {
	flags := os.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	if exclusive {
		flags |= syscall.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return errChanged
	}
	defer f.Close()
	var st syscall.Stat_t
	var seq, size uint64
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFBLK ||
		ioctl(f.Fd(), 0x80081280, unsafe.Pointer(&seq)) != nil || seq == 0 || seq != b.Seq ||
		ioctl(f.Fd(), 0x80081272, unsafe.Pointer(&size)) != nil || size == 0 {
		return errChanged
	}
	// Old partitions are checked against their own snapshot, even if the
	// installer will reuse that partition number for the ESP or root.
	if !b.acceptSize(path, number(st.Rdev), size, systemGiB) {
		return errChanged
	}
	return nil
}

func (b block) acceptNode(path, dev string, size uint64) bool {
	return b.acceptSize(path, dev, size, 0)
}
func (b block) acceptSize(path, dev string, size, systemGiB uint64) bool {
	if path == b.path() {
		return dev == b.Number && size == b.Size && size > 0
	}
	if b.Type != "disk" || dev == b.Number || !majorMinor.MatchString(dev) || b.Size < minDisk || systemGiB != 0 && !b.canSplit(systemGiB) {
		return false
	}
	// Only the two new partitions from layout are formatted.
	switch path {
	case b.part(2):
		return size == 300<<20
	case b.part(4):
		return systemGiB != 0 && size >= b.Size-(systemGiB<<30)-(304<<20) && size <= b.Size-(systemGiB<<30)-(302<<20)
	case b.part(3):
		if systemGiB > 0 {
			return size == systemGiB<<30
		}
		return size > b.Size-(1<<30) && size <= b.Size-(302<<20)
	}
	return false
}

func (b block) memberPartition(child block) bool {
	if child.Type != "part" || !child.member() || len(child.Children) != 0 || !majorMinor.MatchString(child.Number) {
		return false
	}
	for i := 1; i <= 256; i++ {
		if child.path() == b.part(i) {
			return true
		}
	}
	return false
}

// A whole-disk wipe removes the partition table but can leave member
// signatures inside old partitions. Only pass descendants of this disk.
func (d disk) memberTargets() ([]block, error) {
	if !d.member() {
		return nil, nil
	}
	if !d.available(d.memberConfirmed) {
		return nil, errChanged
	}
	var targets []block
	for _, child := range d.Children {
		if child.member() {
			if !d.memberPartition(child) || child.Size == 0 || child.Size > d.Size || child.Number == d.Number {
				return nil, errChanged
			}
			// BLKGETDISKSEQ on a partition returns the parent disk's sequence.
			child.Seq = d.Seq
			targets = append(targets, child)
		}
	}
	return append(targets, d.block), nil
}

const layout = "label: gpt\n" +
	"size=2MiB, type=21686148-6449-6E6F-744E-656564454649\n" +
	"size=300MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B\n" +
	"type=0FC63DAF-8483-4772-8E79-3D69D8477DE4\n"

const (
	minSystemGiB = 16
	bootReserve  = 304 << 20
	minData      = 1 << 30
)

// Account for GPT alignment and the boot partitions before displaying a
// selectable size. A small disk can still be used whole.
func (b block) maxSystemGiB() uint64 {
	if b.Size < (minSystemGiB<<30)+bootReserve+minData {
		return 0
	}
	return (b.Size - bootReserve - minData) >> 30
}
func (b block) canSplit(n uint64) bool {
	return n >= minSystemGiB && n <= b.maxSystemGiB()
}

// Blank explicitly assigns the entire target to Debian. A partial layout
// reserves a separate, unformatted GPT entry, never a loop file on /.
func (d disk) allocation(value string) (disk, error) {
	d.systemGiB = 0
	if value == "" {
		return d, nil
	}
	n, e := strconv.ParseUint(value, 10, 32)
	if e != nil || !d.canSplit(n) {
		return d, errors.New("系统至少 16 GiB，数据至少 1 GiB，留空使用整盘")
	}
	d.systemGiB = n
	return d, nil
}
func (d disk) table() (string, error) {
	if d.systemGiB == 0 {
		return layout, nil
	}
	if _, e := d.allocation(strconv.FormatUint(d.systemGiB, 10)); e != nil {
		return "", e
	}
	return strings.Replace(layout, "type=0FC6", fmt.Sprintf("size=%dGiB, type=0FC6", d.systemGiB), 1) + "type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=ZSLMNAS_DATA\n", nil
}
