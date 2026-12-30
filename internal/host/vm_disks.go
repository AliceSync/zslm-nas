package host

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Virtual media are never below a user-writable data/ directory. Each
// external location is pinned to a published pool and filesystem identity.
func (m *Machine) bindGuestPools(v *VM, newSlots []int) error {
	var pools []Volume
	for i, d := range v.Disks {
		if d.Pool == "local" {
			if d.FSID != "" {
				return errIdentity
			}
			continue
		}
		if pools == nil {
			var e error
			if pools, e = m.records(); e != nil {
				return e
			}
		}
		n := slices.IndexFunc(pools, func(p Volume) bool { return p.Name == d.Pool })
		if n < 0 || !pools[n].Mounted || pools[n].Protection != "" || pools[n].IdentityIssue != "" || pools[n].FSID == "" {
			return fmt.Errorf("硬盘 %d 所需的存储池 %s 未挂载、身份存疑或正受保护", d.Slot, d.Pool)
		}
		if slices.Contains(newSlots, d.Slot) {
			v.Disks[i].FSID = pools[n].FSID
		} else if d.FSID != pools[n].FSID {
			return errIdentity
		}
		root, e := os.Lstat(filepath.Join(m.volumes, d.Pool))
		if e != nil || !root.IsDir() || root.Sys().(*syscall.Stat_t).Uid != 0 || root.Mode().Perm()&0022 != 0 {
			return errIdentity
		}
	}
	return nil
}

func (m *Machine) guestDependency(pool string) error {
	files, e := filepath.Glob(m.vmRecord("*"))
	if e != nil {
		return e
	}
	for _, file := range files {
		var v VM
		if secure.Load(file, &v) != nil || validVM(v) != nil || m.vmRecord(v.Name) != file {
			return errors.New("虚拟机记录异常，无法核对存储依赖")
		}
		if e = guestUses(v, pool); e != nil {
			return e
		}
	}
	return nil
}
func guestUses(v VM, pool string) error {
	for _, d := range v.Disks {
		if d.Pool == pool {
			return fmt.Errorf("虚拟机 %s 的硬盘 %d 使用此存储池，断开的镜像也须保留", v.Name, d.Slot)
		}
	}
	return nil
}

type imagePlan struct {
	files, dirs []string
	keep        bool
}

func (p *imagePlan) rollback() {
	if p.keep {
		return
	}
	for _, f := range p.files {
		_ = os.Remove(f)
	}
	for i := len(p.dirs) - 1; i >= 0; i-- {
		_ = os.Remove(p.dirs[i])
	}
}
func (p *imagePlan) mkdir(dir string, gid int, exclusive bool) error {
	if e := os.Mkdir(dir, 0700); e == nil {
		p.dirs = append(p.dirs, dir)
		return privateImageDir(dir, gid)
	} else if exclusive || !os.IsExist(e) {
		return e
	}
	// Never take ownership of an existing directory from an imported
	// volume. Only reuse a directory with exactly the managed attributes.
	return managedImageDir(dir, gid)
}

func managedImageDir(dir string, gid int) error {
	info, e := os.Lstat(dir)
	parent, pe := os.Lstat(filepath.Dir(dir))
	if e != nil || pe != nil || !parent.IsDir() || !info.IsDir() || gid <= 0 ||
		info.Mode() != os.ModeDir|0710 || info.Sys().(*syscall.Stat_t).Uid != 0 ||
		int(info.Sys().(*syscall.Stat_t).Gid) != gid || info.Sys().(*syscall.Stat_t).Dev != parent.Sys().(*syscall.Stat_t).Dev {
		return errGuestFiles
	}
	return nil
}

func imageCapacity(dir string, need int64, system bool) error {
	var st syscall.Statfs_t
	if e := syscall.Statfs(dir, &st); e != nil {
		return e
	}
	spare := int64(1 << 30)
	if system {
		spare = 4 << 30
	}
	if st.Bsize <= 0 || int64(st.Bavail)*st.Bsize < need+spare {
		return fmt.Errorf("可用空间不足，镜像所在位置须预留 %d GiB 空间", spare>>30)
	}
	return nil
}

const qemuImg = "/usr/bin/qemu-img"

func (m *Machine) createDisk(ctx context.Context, file string, d VMDisk, p *imagePlan) error {
	size := int64(d.Size) << 30
	if e := imageCapacity(filepath.Dir(file), size, d.Pool == "local"); e != nil {
		return e
	}
	f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	p.files = append(p.files, file)
	defer f.Close()
	switch d.Format {
	case "raw":
		if e = syscall.Fallocate(int(f.Fd()), 0, 0, size); e != nil {
			return fmt.Errorf("RAW 空间预留失败，请核对文件系统支持或选择 QCOW2：%w", e)
		}
	case "qcow2":
		// Only the fixed create operation, on a new file in a root-owned
		// directory. No imported backing chains or subcommands.
		if _, e = m.r.run(ctx, 2*time.Minute, nil, qemuImg, "create", "-q", "-f", "qcow2", "-o", "compat=1.1,preallocation=metadata", file, fmt.Sprintf("%dG", d.Size)); e != nil {
			return fmt.Errorf("创建 QCOW2 失败，请检查 qemu-utils：%w", e)
		}
	default:
		return errIdentity
	}
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(file))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

// Reserve every target name exclusively. The plan contains only names
// created by this request, so a failed edit can roll back without ever
// removing an older virtual disk.
func (m *Machine) allocateDisks(ctx context.Context, v VM, slots []int, gid int, p *imagePlan) error {
	local := filepath.Join(m.images, v.Name)
	if err := checkImageMounts(v, local, m.volumes); err != nil {
		return err
	}
	// Create parents first. Every new directory is reserved exclusively
	// within its guest, including branches shared by several new drives.
	before := v
	before.Disks = slices.DeleteFunc(slices.Clone(v.Disks), func(d VMDisk) bool { return slices.Contains(slots, d.Slot) })
	old := guestFolders(before, local, m.volumes)
	all := guestFolders(v, local, m.volumes)
	for _, dir := range slices.Sorted(maps.Keys(all)) {
		if old[dir] != nil {
			continue
		}
		if all[filepath.Dir(dir)] == nil {
			// The per-pool vm-images directory can contain other guests.
			if err := p.mkdir(filepath.Dir(dir), gid, false); err != nil {
				return err
			}
		}
		if err := p.mkdir(dir, gid, true); err != nil {
			return err
		}
	}
	for _, d := range v.Disks {
		if !slices.Contains(slots, d.Slot) {
			continue
		}
		dir := v.diskDir(d, local, m.volumes)
		if e := m.createDisk(ctx, filepath.Join(dir, v.diskName(d)), d, p); e != nil {
			return e
		}
	}
	return nil
}

func checkQCOW2(dir *os.Root, file string, size int64) bool {
	f, e := dir.Open(file)
	if e != nil {
		return false
	}
	defer f.Close()
	var header [104]byte
	if _, e = io.ReadFull(f, header[:]); e != nil {
		return false
	}
	be := binary.BigEndian
	return be.Uint32(header[:4]) == 0x514649fb && be.Uint32(header[4:]) == 3 && be.Uint64(header[8:]) == 0 && be.Uint32(header[16:]) == 0 && be.Uint64(header[24:]) == uint64(size) && be.Uint32(header[32:]) == 0 && be.Uint64(header[72:])&4 == 0
}

type imageFolder struct {
	path  string
	root  *os.Root
	files map[string]VMDisk
}
type imageFolders []imageFolder

func (folders imageFolders) close() {
	for _, d := range folders {
		d.root.Close()
	}
}

// Device numbers alone cannot distinguish a same-filesystem bind mount.
func checkImageMounts(v VM, local, volumes string) error {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	roots := map[string]bool{local: true}
	for _, d := range v.Disks {
		if d.Pool != "local" {
			roots[filepath.Dir(v.diskBase(d, local, volumes))] = true
		}
	}
	return checkMediaMountTable(string(raw), roots)
}
func checkMediaMountTable(raw string, roots map[string]bool) error {
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return errGuestFiles
		}
		for base := range roots {
			path := strings.ReplaceAll(base, " ", `\040`)
			if fields[4] == path || strings.HasPrefix(fields[4], path+"/") {
				return errGuestFiles
			}
		}
	}
	return nil
}

const imageDirectory = "subdirectory"

func guestFolders(v VM, local, volumes string) map[string]map[string]VMDisk {
	folders := map[string]map[string]VMDisk{local: {"boot.iso": {}}}
	for _, d := range v.Disks {
		dir := v.diskBase(d, local, volumes)
		if folders[dir] == nil {
			folders[dir] = map[string]VMDisk{}
		}
		for _, component := range strings.Split(filepath.Dir(d.Image), "/") {
			if component == "." {
				continue
			}
			folders[dir][component] = VMDisk{Format: imageDirectory}
			dir = filepath.Join(dir, component)
			if folders[dir] == nil {
				folders[dir] = map[string]VMDisk{}
			}
		}
		folders[dir][v.diskName(d)] = d
	}
	return folders
}

var errGuestFiles = errors.New("虚拟机目录、镜像类型或容量已变化，保留原有配置和磁盘")

func checkImageDir(dir string, files map[string]VMDisk, isoSize int64) (*os.Root, error) {
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0710 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, errGuestFiles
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
		return nil, errGuestFiles
	}
	d, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	names, e := d.Readdirnames(len(files) + 1)
	d.Close()
	if e != nil || len(names) != len(files) {
		return nil, errGuestFiles
	}
	for _, file := range names {
		disk, found := files[file]
		f, e := root.Lstat(file)
		if !found || e != nil {
			return nil, errGuestFiles
		}
		if disk.Format == imageDirectory {
			if !f.IsDir() || f.Mode() != os.ModeDir|0710 || f.Sys().(*syscall.Stat_t).Dev != info.Sys().(*syscall.Stat_t).Dev || f.Sys().(*syscall.Stat_t).Uid != info.Sys().(*syscall.Stat_t).Uid {
				return nil, errGuestFiles
			}
			continue
		}
		if !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || f.Sys().(*syscall.Stat_t).Nlink != 1 || f.Sys().(*syscall.Stat_t).Dev != info.Sys().(*syscall.Stat_t).Dev {
			return nil, errGuestFiles
		}
		size := int64(disk.Size) << 30
		if file == "boot.iso" {
			if f.Size() != isoSize || f.Size() < 32774 || f.Size() > MaxISO {
				return nil, errGuestFiles
			}
		} else if disk.Format == "raw" && f.Size() != size || disk.Format == "qcow2" && !checkQCOW2(root, file, size) {
			return nil, errGuestFiles
		}
	}
	ok = true
	return root, nil
}

func (m *Machine) verifyGuest(v VM) (imageFolders, error) {
	if e := m.bindGuestPools(&v, nil); e != nil {
		return nil, e
	}
	gid, e := qemuGID()
	if e != nil {
		return nil, e
	}
	local := filepath.Join(m.images, v.Name)
	if err := checkImageMounts(v, local, m.volumes); err != nil {
		return nil, err
	}
	var folders imageFolders
	tree := guestFolders(v, local, m.volumes)
	for _, dir := range slices.Sorted(maps.Keys(tree)) {
		files := tree[dir]
		if (dir != local && managedImageDir(filepath.Dir(dir), gid) != nil) || managedImageDir(dir, gid) != nil {
			folders.close()
			return nil, errGuestFiles
		}
		root, e := checkImageDir(dir, files, v.ISOSize)
		if e != nil {
			folders.close()
			return nil, e
		}
		folders = append(folders, imageFolder{dir, root, files})
	}
	// Children are removed before their parents. Parent handles stay open.
	slices.Reverse(folders)
	return folders, nil
}
