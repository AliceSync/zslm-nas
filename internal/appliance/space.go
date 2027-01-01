package appliance

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Keep a separate budget for Debian security upgrades. Optional packages,
// applications, virtual disks and swap must leave it intact.
const MaintenanceReserve int64 = 4 << 30
const minimumFree int64 = 1 << 30

var ErrAllocating = errors.New("其他任务正在分配系统盘空间，请在软件包、镜像或磁盘任务完成后重试")

// LockAllocation serializes large allocations in both the privileged agent
// and systemd maintenance jobs. Use the same directory inode across their
// mount namespaces. Closing the descriptor (including a process crash)
// releases the lock. Never wait behind another service or lock reads and
// cleanup. Callers must measure available space *after* acquiring this lock.
func LockAllocation(db string) (*os.File, error) {
	f, err := os.OpenFile(db, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrAllocating
		}
		return nil, err
	}
	return f, nil
}

type SystemSpace struct {
	Total     int64 `json:"total"`
	Used      int64 `json:"used"`
	Free      int64 `json:"free"`
	Reserved  int64 `json:"reserved"`
	Available int64 `json:"available"`
}

func SystemVolume(dir string) (SystemSpace, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return SystemSpace{}, err
	}
	if st.Bsize <= 0 || st.Blocks > uint64(math.MaxInt64/st.Bsize) || st.Bfree > st.Blocks || st.Bavail > st.Bfree {
		return SystemSpace{}, errors.New("系统容量不可用")
	}
	free := int64(st.Bavail) * st.Bsize
	return SystemSpace{Total: int64(st.Blocks) * st.Bsize, Used: int64(st.Blocks-st.Bfree) * st.Bsize, Free: free, Reserved: MaintenanceReserve, Available: max(0, free-MaintenanceReserve)}, nil
}
func requireCapacity(space SystemSpace, download, installed int64, optional bool) error {
	floor := minimumFree
	if optional {
		floor = MaintenanceReserve
	}
	if download < 0 || installed < 0 || download > math.MaxInt64-installed {
		return errors.New("软件包容量无效，请刷新软件源")
	}
	if space.Free < floor || space.Free-floor < download+installed {
		return fmt.Errorf("系统分区空间不足。剩余 %d MiB，下载与展开至少需要 %d MiB，还须保留 %d GiB。请先清理系统盘", space.Free>>20, (download+installed)>>20, floor>>30)
	}
	return nil
}

// Match the exact versions in the already reviewed plan. Installed-Size
// covers unpacked files, even if .debs were cached before the request.
func packageSizes(raw string, changes []Package) (int64, error) {
	sizes := map[string]int64{}
	for _, paragraph := range strings.Split(raw, "\n\n") {
		var name, ver, arch string
		var size int64 = -1
		for line := range strings.SplitSeq(paragraph, "\n") {
			k, v, _ := strings.Cut(line, ": ")
			switch k {
			case "Package":
				name = v
			case "Version":
				ver = v
			case "Architecture":
				arch = v
			case "Installed-Size":
				n, e := strconv.ParseInt(v, 10, 40)
				if e == nil && n >= 0 {
					size = n
				}
			}
		}
		if size < 0 || name == "" || ver == "" {
			continue
		}
		for _, key := range []string{name + "=" + ver, name + ":" + arch + "=" + ver} {
			sizes[key] = max(sizes[key], (size+1)<<10)
		}
	}
	var total int64
	for _, pkg := range changes {
		n := sizes[pkg.Name+"="+pkg.To]
		if n == 0 {
			return 0, fmt.Errorf("无法核实 %s 的安装大小，请刷新软件源", pkg.Name)
		}
		total += n
	}
	return total, nil
}
func (m *Engine) unpackedSize(ctx context.Context, changes []Package) (int64, error) {
	var total int64
	for len(changes) > 0 {
		group := changes[:min(len(changes), 48)]
		args := []string{"-o", "Dir::Etc::sourcelist=" + source, "-o", "Dir::Etc::sourceparts=-", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "show"}
		for _, pkg := range group {
			args = append(args, pkg.Name+"="+pkg.To)
		}
		raw, e := m.quick(ctx, aptCache, args...)
		if e != nil {
			return 0, e
		}
		n, e := packageSizes(raw, group)
		if e != nil {
			return 0, e
		}
		total += n
		changes = changes[len(group):]
	}
	return total, nil
}
func (m *Engine) checkRoom(download, unpack int64, optional bool) error {
	space, e := SystemVolume(m.path("/"))
	if e != nil {
		return e
	}
	return requireCapacity(space, download, unpack, optional)
}
