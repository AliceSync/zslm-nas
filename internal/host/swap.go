package host

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const swapUnit = 256
const maxSwapMiB = 64 * 1024

type SwapStatus struct {
	Size      int    `json:"sizeMiB"`
	Used      int64  `json:"used"`
	Active    bool   `json:"active"`
	Automatic bool   `json:"automatic"`
	Available int64  `json:"memoryAvailable"`
	Total     int64  `json:"memoryTotal"`
	Other     int64  `json:"external"`
	Token     string `json:"token"`
}
type swapConfig struct {
	Size      int    `json:"sizeMiB"`
	Inode     uint64 `json:"inode"`
	Automatic bool   `json:"automatic"`
}

func swapSize(n int, space appliance.SystemSpace) error {
	if n < swapUnit || n%swapUnit != 0 || n > maxSwapMiB {
		return errors.New("虚拟内存按 256 MiB 分配，最大 64 GiB")
	}
	if int64(n)<<20 > space.Available {
		return errors.New("分配后系统分区须保留 4 GiB 用于维护")
	}
	return nil
}
func readSwap(text, memory, file string) (s SwapStatus, err error) {
	for line := range strings.SplitSeq(memory, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "kB" {
			continue
		}
		n, _ := strconv.ParseInt(f[1], 10, 50)
		if f[0] == "MemAvailable:" {
			s.Available = n << 10
		}
		if f[0] == "MemTotal:" {
			s.Total = n << 10
		}
	}
	if !strings.HasPrefix(text, "Filename") {
		return s, os.ErrInvalid
	}
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "Filename" {
			continue
		}
		if len(f) != 5 {
			return s, os.ErrInvalid
		}
		size, e := strconv.ParseInt(f[2], 10, 50)
		if e != nil || size < 0 {
			return s, os.ErrInvalid
		}
		if f[0] != file {
			s.Other += size << 10
			continue
		}
		used, e := strconv.ParseInt(f[3], 10, 50)
		if e != nil || used < 0 || used > size || f[1] != "file" || s.Active {
			return s, os.ErrInvalid
		}
		s.Active = true
		s.Used = used << 10
	}
	return s, nil
}
func (m *Machine) swapPaths() (string, string) {
	return filepath.Join(m.db, "paging.swap"), filepath.Join(m.db, "paging.json")
}
func inspectSwap(file string, cfg swapConfig) error {
	st, e := os.Lstat(file)
	if e != nil {
		return e
	}
	id, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || id.Uid != 0 || id.Nlink != 1 || id.Ino != cfg.Inode || st.Size() != int64(cfg.Size)<<20 || id.Blocks*512 < st.Size() || cfg.Size < swapUnit || cfg.Size > maxSwapMiB || cfg.Size%swapUnit != 0 {
		return errors.New("交换文件身份或容量异常，拒绝操作")
	}
	return nil
}
func (m *Machine) swapInfo() (SwapStatus, swapConfig, error) {
	file, meta := m.swapPaths()
	var cfg swapConfig
	b, e := os.ReadFile("/proc/swaps")
	if e != nil {
		return SwapStatus{}, cfg, e
	}
	s, e := readSwap(string(b), field("/proc/meminfo"), file)
	if e != nil {
		return s, cfg, e
	}
	err := secure.Load(meta, &cfg)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if _, e := os.Lstat(file); !os.IsNotExist(e) || s.Active {
			return s, cfg, errors.New("发现未登记的交换文件，请在控制台核实")
		}
	case err != nil:
		return s, cfg, err
	default:
		if e := inspectSwap(file, cfg); e != nil {
			return s, cfg, e
		}
	}
	s.Token = revisionOf([]any{cfg, s.Active})
	s.Size, s.Automatic = cfg.Size, cfg.Automatic
	return s, cfg, nil
}
func (m *Machine) createSwap(ctx context.Context, n int, space appliance.SystemSpace) error {
	if err := swapSize(n, space); err != nil {
		return err
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(m.db, &fs) != nil || fs.Type != 0xef53 {
		return errors.New("虚拟内存仅支持本机 ext4 系统分区")
	}
	file, meta := m.swapPaths()
	f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	committed := false
	defer func() {
		f.Close()
		if !committed {
			_ = os.Remove(file)
		}
	}()
	if e = syscall.Fallocate(int(f.Fd()), 0, 0, int64(n)<<20); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	st, e := f.Stat()
	if e != nil {
		return e
	}
	cfg := swapConfig{Inode: st.Sys().(*syscall.Stat_t).Ino, Size: n}
	if e = f.Close(); e != nil {
		return e
	}
	if e = inspectSwap(file, cfg); e != nil {
		return e
	}
	if _, e = m.r.run(ctx, time.Minute, nil, "/usr/sbin/mkswap", file); e != nil {
		return e
	}
	if e = secure.Save(meta, cfg); e != nil {
		return e
	}
	committed = true
	return nil
}
func (m *Machine) swap(ctx context.Context, r Request) (Reply, error) {
	if !m.swapMu.TryLock() {
		return Reply{}, errors.New("虚拟内存正在变更")
	}
	defer m.swapMu.Unlock()
	s, cfg, e := m.swapInfo()
	if e != nil {
		return Reply{}, e
	}
	if r.Action == "create" {
		allocation, err := appliance.LockAllocation(m.db)
		if err != nil {
			return Reply{}, err
		}
		defer allocation.Close()
	}
	space, e := appliance.SystemVolume(m.db)
	if e != nil {
		return Reply{}, e
	}
	if r.Action == "" {
		return Reply{Swap: &s, Space: &space}, nil
	}
	if r.Owner == "" || !secure.Same(s.Token, r.Token) {
		return Reply{}, errPlan
	}
	file, meta := m.swapPaths()
	switch r.Action {
	case "create":
		if s.Size != 0 {
			return Reply{}, errPlan
		}
		e = m.createSwap(ctx, r.SizeMiB, space)
	case "enable", "disable":
		if cfg.Size == 0 {
			return Reply{}, errPlan
		}
		enable := r.Action == "enable"
		if !enable && s.Active && s.Available < s.Used+(512<<20) {
			return Reply{}, errors.New("可用内存不足以安全停用交换区，请先释放内存")
		}
		if s.Active != enable {
			cmd := "/usr/sbin/swapoff"
			if enable {
				cmd = "/usr/sbin/swapon"
			}
			if _, e = m.r.run(context.Background(), 3*time.Minute, nil, cmd, file); e != nil {
				return Reply{}, e
			}
		}
		cfg.Automatic = enable
		e = secure.Save(meta, cfg)
	case "remove":
		if cfg.Size == 0 || s.Active || s.Automatic {
			return Reply{}, errors.New("请先停用虚拟内存")
		}
		if e = os.Remove(file); e == nil {
			e = os.Remove(meta)
		}
	default:
		return Reply{}, os.ErrPermission
	}
	if e != nil {
		return Reply{}, e
	}
	s, _, e = m.swapInfo()
	if e != nil {
		return Reply{}, e
	}
	if (r.Action == "enable" && !s.Active) || (r.Action == "disable" && s.Active) {
		return Reply{}, fmt.Errorf("内核尚未完成交换区切换，请重新检查")
	}
	space, e = appliance.SystemVolume(m.db)
	return Reply{Swap: &s, Space: &space}, e
}
func (m *Machine) restoreSwap(ctx context.Context) {
	m.swapMu.Lock()
	defer m.swapMu.Unlock()
	file, meta := m.swapPaths()
	if _, e := os.Lstat(meta); os.IsNotExist(e) {
		return
	}
	s, _, e := m.swapInfo()
	if e == nil && s.Automatic && !s.Active {
		_, e = m.r.run(ctx, time.Minute, nil, "/usr/sbin/swapon", file)
	}
	if e != nil {
		log.Printf("restore managed swap: %v", e)
	}
}
func demoSpace() *appliance.SystemSpace {
	return &appliance.SystemSpace{Total: 32 << 30, Used: 6 << 30, Free: 25 << 30, Reserved: 4 << 30, Available: 21 << 30}
}
func (d *Demo) swap(r Request) (Reply, error) {
	space := demoSpace()
	s := d.swapStatus
	if r.Action != "" && (r.Owner == "" || s.Token != r.Token) {
		return Reply{}, errPlan
	}
	switch r.Action {
	case "":
	case "create":
		if s.Size != 0 {
			return Reply{}, errPlan
		}
		if e := swapSize(r.SizeMiB, *space); e != nil {
			return Reply{}, e
		}
		s.Size = r.SizeMiB
	case "enable", "disable":
		if s.Size == 0 {
			return Reply{}, errPlan
		}
		s.Active = r.Action == "enable"
		s.Automatic = s.Active
	case "remove":
		if s.Active || s.Size == 0 {
			return Reply{}, errPlan
		}
		s.Size = 0
	default:
		return Reply{}, os.ErrPermission
	}
	s.Available = 6 << 30
	s.Total = 8 << 30
	s.Token = revisionOf([]any{s.Size, s.Active, s.Token, r.Action != ""})
	if r.Action == "" && d.swapStatus.Token != "" {
		s.Token = d.swapStatus.Token
	}
	d.swapStatus = s
	space.Free -= int64(s.Size) << 20
	space.Available -= int64(s.Size) << 20
	space.Used += int64(s.Size) << 20
	return Reply{Swap: &s, Space: space}, nil
}
