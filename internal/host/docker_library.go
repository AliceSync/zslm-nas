package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

const libraryFile = "docker-libraries.json"
const dockerReady = "/run/zslm-nas-docker/ready"

var errLibrary = errors.New("Docker 库身份或目录不符，已停止操作。请检查存储池及备份")
var errDockerBusy = errors.New("Docker 正在拉取镜像或处理其他请求，请稍后重试")
var errDockerMount = errors.New("Docker 数据目录被占用或已有数据。请先核对本机 Docker 和 containerd，系统不会覆盖原目录")

type dockerLibrary struct {
	shop.Location
	Key    string
	Driver string
	Root   uint64
	Inodes [3]uint64
}
type librarySet struct {
	Active    string
	Removing  string `json:",omitempty"`
	Libraries []dockerLibrary
}

type dockerPart struct {
	name, dest string
	mode       os.FileMode
}

var dockerParts = [3]dockerPart{
	{"engine", docker.EngineDir, 0710},
	{"containerd", docker.RuntimeDir, 0711},
	{"pull", docker.PullDir, 0711},
}

func (s librarySet) validate() error {
	keys, pools := map[string]bool{}, map[string]bool{}
	if len(s.Libraries) > 256 {
		return errLibrary
	}
	for _, l := range s.Libraries {
		if !l.Valid() || l.Pool == "" || !secure.Hex(l.Key, 32) || l.Root == 0 || slices.Contains(l.Inodes[:], 0) || keys[l.Key] || pools[l.Pool] || l.Driver != "overlay2" && l.Driver != "vfs" {
			return errLibrary
		}
		keys[l.Key], pools[l.Pool] = true, true
	}
	if s.Active != "" && !keys[s.Active] || s.Removing != "" && (s.Active != "" || !keys[s.Removing]) {
		return errLibrary
	}
	return nil
}
func (s librarySet) active() (dockerLibrary, bool) { return s.find(s.Active) }
func (s librarySet) find(key string) (dockerLibrary, bool) {
	for _, l := range s.Libraries {
		if l.Key == key {
			return l, true
		}
	}
	return dockerLibrary{}, false
}
func (m *Machine) libraries() (librarySet, error) {
	var s librarySet
	err := secure.LoadBounded(filepath.Join(m.db, libraryFile), &s, 512<<10)
	if errors.Is(err, os.ErrNotExist) {
		return librarySet{}, nil
	}
	if err != nil || s.validate() != nil {
		return librarySet{}, errLibrary
	}
	return s, nil
}
func (m *Machine) saveLibraries(s librarySet) error {
	if e := s.validate(); e != nil {
		return e
	}
	return secure.Save(filepath.Join(m.db, libraryFile), s)
}

func memberStat(parent, dir string) (uint64, error) {
	st, e := os.Lstat(dir)
	base, b := os.Lstat(parent)
	if e != nil || b != nil || !base.IsDir() || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return 0, errLibrary
	}
	s := st.Sys().(*syscall.Stat_t)
	if s.Uid != uint32(os.Geteuid()) || s.Dev != base.Sys().(*syscall.Stat_t).Dev {
		return 0, errLibrary
	}
	return s.Ino, nil
}
func (l dockerLibrary) verify(point string) (string, error) {
	if !secure.Hex(l.Key, 32) {
		return "", errLibrary
	}
	path, e := systemDir(point, false, "docker", l.Key)
	if e != nil {
		return "", errLibrary
	}
	if n, e := memberStat(point, path); e != nil || n != l.Root {
		return "", errLibrary
	}
	for i, p := range dockerParts {
		if n, e := memberStat(point, filepath.Join(path, p.name)); e != nil || n != l.Inodes[i] {
			return "", errLibrary
		}
	}
	return path, nil
}
func newLibrary(point string, loc shop.Location, driver string) (dockerLibrary, error) {
	var l dockerLibrary
	if !loc.Valid() || loc.Pool == "" || driver != "overlay2" && driver != "vfs" {
		return l, errLibrary
	}
	base, err := systemDir(point, true, "docker")
	if err != nil {
		return l, err
	}
	l = dockerLibrary{Location: loc, Key: secure.Random(32), Driver: driver}
	path := filepath.Join(base, l.Key)
	if err = os.Mkdir(path, 0700); err != nil {
		return l, err
	}
	complete := false
	defer func() {
		if !complete {
			for _, p := range dockerParts {
				_ = os.Remove(filepath.Join(path, p.name))
			}
			_ = os.Remove(path)
		}
	}()
	if l.Root, err = memberStat(point, path); err != nil {
		return l, err
	}
	for i, p := range dockerParts {
		dir := filepath.Join(path, p.name)
		if err = os.Mkdir(dir, p.mode); err != nil {
			return l, err
		}
		if err = os.Chmod(dir, p.mode); err != nil {
			return l, err
		}
		if l.Inodes[i], err = memberStat(point, dir); err != nil {
			return l, err
		}
	}
	if _, e := l.verify(point); e != nil {
		return l, e
	}
	if err = syncLibraryDir(path); err != nil {
		return l, err
	}
	if err = syncLibraryDir(base); err != nil {
		return l, err
	}
	complete = true
	return l, nil
}
func syncLibraryDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (l dockerLibrary) environment() string {
	return "DOCKER_OPTS=--storage-driver=" + l.Driver + "\n# " + l.Key + "\n"
}

// Never start from an empty system directory. Validate all three target
// inodes against a specific registered pool, also after an agent restart.
func (l dockerLibrary) bound(path string) bool {
	b, err := os.ReadFile(dockerReady)
	if err != nil || string(b) != l.environment() {
		return false
	}
	for _, p := range dockerParts {
		if !sameMount(filepath.Join(path, p.name), p.dest) {
			return false
		}
	}
	return true
}
func sameMount(source, dest string) bool {
	src, e := os.Lstat(source)
	target, t := os.Lstat(dest)
	_, mounted := mountInfo(dest)
	return mounted && e == nil && t == nil && src.IsDir() && target.IsDir() && os.SameFile(src, target)
}
func (m *Machine) libraryPath(l dockerLibrary) (string, error) {
	point, e := m.appRoot(l.Location)
	if e != nil {
		return "", e
	}
	return l.verify(point)
}

func (m *Machine) libraryView(s librarySet, vs []Volume) docker.Storage {
	p, e := m.storedLocation()
	st := docker.Storage{}
	if e != nil {
		st.Warning = e.Error()
	} else {
		st.Target = p.target(scopeDocker).Pool
		if st.Target != "" && !locationReady(p.target(scopeDocker), vs) {
			st.Warning = errAppLocation.Error()
		}
	}
	for _, l := range s.Libraries {
		st.Libraries = append(st.Libraries, l.Pool)
	}
	slices.Sort(st.Libraries)
	if l, removing := s.find(s.Removing); removing {
		st.Pool, st.Driver, st.Removing = l.Pool, l.Driver, true
		st.Warning = "上次移除空库中断。请恢复原存储池后继续清理，完成前无法启用其他库"
	} else if l, ok := s.active(); ok {
		st.Pool, st.Driver = l.Pool, l.Driver
		if path, e := m.libraryPath(l); e != nil {
			st.Warning = e.Error()
		} else if !l.bound(path) {
			st.Warning = "运行库尚未启用。核对存储池后重试，或停用并检查 Docker 服务日志"
		} else {
			st.Ready = true
		}
	}
	raw, _ := json.Marshal(s)
	st.Token = secure.Digest("docker-v1/" + appChoice(p, vs).Token + "/" + string(raw) + fmt.Sprint(st.Ready))
	return st
}

func (m *Machine) selectLibrary(s *librarySet) (dockerLibrary, error) {
	loc, err := m.appLocation(scopeDocker)
	if err != nil {
		return dockerLibrary{}, err
	}
	for _, l := range s.Libraries {
		if l.Pool == loc.Pool {
			if l.Location != loc {
				return l, errLibrary
			}
			_, err = m.libraryPath(l)
			return l, err
		}
	}
	if len(s.Libraries) >= 256 {
		return dockerLibrary{}, errors.New("运行库数量已达上限，请先移除空库")
	}
	point, err := m.appRoot(loc)
	if err != nil {
		return dockerLibrary{}, err
	}
	var v Volume
	if secure.Load(m.recordFile(loc.Pool), &v) != nil || v.RegistrationID() != loc.Registration {
		return dockerLibrary{}, errLibrary
	}
	driver := "overlay2"
	if isZFS(v.Level) {
		driver = "vfs"
	}
	l, err := newLibrary(point, loc, driver)
	if err != nil {
		return l, err
	}
	// A failed engine start still reserves both the new directory and the
	// pool. Retrying reopens this exact library, never an empty replacement.
	s.Libraries = append(s.Libraries, l)
	return l, m.saveLibraries(*s)
}

func (m *Machine) libraryDependency(pool string, retire bool) error {
	s, err := m.libraries()
	if err != nil {
		return err
	}
	for _, l := range s.Libraries {
		if l.Pool == pool {
			if l.Key == s.Active {
				return errors.New("此池正在承载 Docker 镜像与运行数据。请在 Docker 中先停用运行库")
			}
			if retire {
				return errors.New("池上保留了 Docker 库。请先核对备份并在 Docker 中释放空库")
			}
		}
		if retire || l.Key == s.Active {
			h := docker.Host{DB: m.db, Library: l.Key}
			if e := h.Dependency(pool, retire); e != nil {
				return e
			}
		}
	}
	return nil
}

func (m *Machine) guardDocker(ctx context.Context, pool string) error {
	m.dockerMu.Lock()
	defer m.dockerMu.Unlock()
	s, e := m.libraries()
	if e != nil {
		return e
	}
	l, ok := s.active()
	if !ok {
		return nil
	}
	if l.Pool != pool {
		return (docker.Host{DB: m.db, Library: l.Key}).StopPool(ctx, pool)
	}
	m.docker.Interrupt()
	return m.stopLibrary(ctx, l, true)
}
func (m *Machine) engineCtl(ctx context.Context, args ...string) error {
	_, e := m.r.run(ctx, 75*time.Second, nil, systemctl, args...)
	return e
}
