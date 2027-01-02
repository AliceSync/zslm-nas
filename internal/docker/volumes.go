package docker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Dedicated data live next to, never below, the user-writable data root.
// The pool map is assembled from live, unprotected, signed-off mounts by
// the storage agent while holding the same exclusion gate used by detach.
type Host struct {
	DB, Root        string
	Library, Driver string
	Boot            string
	Pools           map[string]string
	Protected       []int
}
type volumeRecord struct {
	Volume
	Registration string
	Key          string
	Inode        uint64
}
type managed struct {
	// Empty for manual start. Otherwise the most recent boot for which
	// a start was attempted, or on which the user enabled this option.
	Boot   string
	Spec   Spec
	Marker string
	ID     string
}
type registry struct {
	Revision uint64
	Custom   []string
	Managed  []managed
	Volumes  []volumeRecord
}

func (h Host) file() string {
	if h.Library != "" {
		return filepath.Join(h.DB, "docker-registry-"+h.Library+".json")
	}
	return filepath.Join(h.DB, "docker.json")
}
func (h Host) token(s registry) string {
	if h.Library == "" {
		return s.token()
	}
	// A recreation can reuse a pool name but not its registration. Seal
	// the candidate volume locations as well as the active engine.
	pools, _ := json.Marshal(h.Pools)
	return secure.Digest(h.Library + "/" + s.token() + "/" + string(pools))
}
func (r registry) token() string {
	j, _ := json.Marshal(r)
	return secure.Digest(string(j))
}
func (h Host) read() (registry, error) {
	var s registry
	if h.Library != "" && !validID.MatchString(h.Library) {
		return s, errBad
	}
	err := secure.LoadBounded(h.file(), &s, 2<<20)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return registry{}, err
	}
	if _, err = registries(s.Custom); err != nil {
		return registry{}, err
	}
	if len(s.Managed) > 128 || len(s.Volumes) > 256 {
		return registry{}, errBad
	}
	used := map[string]bool{}
	for _, v := range s.Volumes {
		k := v.Pool + "/" + v.Name
		if !model.Name(v.Pool) || !name.MatchString(v.Name) || !secure.Hex(v.Registration, 32) || !validID.MatchString(v.Key) || v.Inode == 0 || used[k] || v.UID < 1000 || v.UID > 65534 {
			return registry{}, errBad
		}
		used[k] = true
	}
	for _, v := range s.Managed {
		if v.Boot != "" && (!validID.MatchString(v.Boot) || v.ID == "") || v.Spec.validate(nil) != nil || !validID.MatchString(v.Marker) || v.ID != "" && !validID.MatchString(v.ID) || len(v.Spec.Env)+len(v.Spec.Args) > 0 || used[v.Spec.Name] {
			return registry{}, errBad
		}
		used[v.Spec.Name] = true
		for _, m := range v.Spec.Mounts {
			if s.volume(m) < 0 {
				return registry{}, errBad
			}
		}
	}
	return s, nil
}
func (h Host) save(s *registry) error {
	s.Revision++
	return secure.Save(h.file(), s)
}
func (s registry) volume(m Mount) int {
	return slices.IndexFunc(s.Volumes, func(v volumeRecord) bool { return v.Pool == m.Pool && v.Name == m.Name })
}
func (s registry) attached(v volumeRecord) string {
	for _, c := range s.Managed {
		for _, m := range c.Spec.Mounts {
			if m.Name == v.Name && m.Pool == v.Pool {
				return c.Spec.Name
			}
		}
	}
	return ""
}
func (h Host) Dependency(pool string, destructive bool) error {
	s, e := h.read()
	if e != nil {
		return errors.New("Docker 卷记录无法核对，请检查系统日志")
	}
	for _, v := range s.Volumes {
		if v.Pool != pool {
			continue
		}
		if c := s.attached(v); c != "" {
			return fmt.Errorf("Docker 容器 %s 正关联专属卷 %s，请先移除容器（保留卷）", c, v.Name)
		}
		if destructive {
			return fmt.Errorf("请先处理存储池上的 Docker 专属卷 %s", v.Name)
		}
	}
	return nil
}
func (h Host) directory(pool string, create bool) (string, uint64, error) {
	if h.Pools[pool] == "" || !model.Name(pool) {
		return "", 0, errors.New("专属卷所在存储池已离线、受保护或未通过身份检查")
	}
	base := filepath.Join(h.Root, pool)
	sys, err := local.SystemDir(base, create)
	if err != nil {
		return "", 0, err
	}
	d := filepath.Join(sys, "docker-volumes")
	root := func(dir string) (uint64, error) {
		fi, e := os.Lstat(dir)
		if e != nil {
			return 0, e
		}
		st := fi.Sys().(*syscall.Stat_t)
		if !fi.IsDir() || st.Uid != 0 || fi.Mode().Perm()&0022 != 0 || dir != base && fi.Mode().Perm() != 0700 {
			return 0, os.ErrPermission
		}
		return uint64(st.Dev), nil
	}
	dev, err := root(base)
	if err != nil {
		return "", 0, err
	}
	if create {
		if e := os.Mkdir(d, 0700); e != nil && !os.IsExist(e) {
			return "", 0, e
		}
	}
	if num, e := root(d); e != nil || num != dev {
		return "", 0, errors.New("Docker 专属目录缺失或身份不符")
	}
	return d, dev, nil
}
func (h Host) verify(v volumeRecord) (string, error) {
	d, dev, e := h.directory(v.Pool, false)
	if e != nil {
		return "", e
	}
	if v.Registration != h.Pools[v.Pool] || !validID.MatchString(v.Key) {
		return "", ErrChanged
	}
	folder := filepath.Join(d, v.Key)
	st, e := os.Lstat(folder)
	if e != nil {
		return "", errors.New("Docker 专属卷缺失，拒绝新建同名目录")
	}
	meta := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || meta.Ino != v.Inode || uint64(meta.Dev) != dev || int(meta.Uid) != v.UID {
		return "", ErrChanged
	}
	return folder, nil
}
func (h Host) paths(r *registry, s Spec, create bool) ([]string, error) {
	var paths []string
	for _, m := range s.Mounts {
		n := r.volume(m)
		if n < 0 {
			if !create || m.ReadOnly {
				return nil, errors.New("新卷需要读写权限，只读挂载请选择已有卷")
			}
			if len(r.Volumes) >= 256 {
				return nil, errors.New("专属卷数量已达上限")
			}
			root, _, e := h.directory(m.Pool, true)
			if e != nil {
				return nil, e
			}
			key := secure.Random(32)
			dir := filepath.Join(root, key)
			if e = os.Mkdir(dir, 0700); e != nil {
				return nil, e
			}
			if e = os.Chown(dir, s.UID, s.UID); e != nil {
				_ = os.Remove(dir)
				return nil, e
			}
			st, e := os.Lstat(dir)
			if e != nil {
				return nil, e
			}
			r.Volumes = append(r.Volumes, volumeRecord{Volume: Volume{Pool: m.Pool, Name: m.Name, UID: s.UID}, Registration: h.Pools[m.Pool], Inode: st.Sys().(*syscall.Stat_t).Ino, Key: key})
			if e = h.save(r); e != nil {
				_ = os.Remove(dir)
				return nil, e
			}
			n = len(r.Volumes) - 1
		}
		v := r.Volumes[n]
		if v.UID != s.UID || create && r.attached(v) != "" {
			return nil, errors.New("专属卷已关联其他容器，或 UID 不一致")
		}
		p, e := h.verify(v)
		if e != nil {
			return nil, e
		}
		paths = append(paths, p)
	}
	return paths, nil
}
func (h Host) purge(s *registry, id string) error {
	pool, n, ok := strings.Cut(id, "/")
	i := s.volume(Mount{Pool: pool, Name: n})
	if !ok || i < 0 {
		return errBad
	}
	v := s.Volumes[i]
	if s.attached(v) != "" {
		return errors.New("专属卷仍被容器使用")
	}
	dir, e := h.verify(v)
	if e != nil {
		return e
	}
	// Container processes cannot mount subtrees. Refuse to remove anything
	// if an out-of-band host mount has since appeared under this private path.
	tab, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return e
	}
	for line := range strings.Lines(string(tab)) {
		fields := strings.Fields(line)
		if len(fields) < 6 || strings.HasPrefix(fields[4]+"/", dir+"/") {
			return errors.New("专属卷存在挂载依赖，无法清理")
		}
	}
	if e = os.RemoveAll(dir); e != nil {
		return e
	}
	s.Volumes = slices.Delete(s.Volumes, i, i+1)
	return h.save(s)
}
