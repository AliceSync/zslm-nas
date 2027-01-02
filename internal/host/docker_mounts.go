package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Do not overlay any preexisting daemon state. Neither a symlink nor a
// directory writable by a non-privileged owner is a valid mount target.
func dockerDestination(path string) error {
	if err := os.Mkdir(path, 0711); err != nil && !os.IsExist(err) {
		return err
	}
	if _, err := memberStat(filepath.Dir(path), path); err != nil {
		return errDockerMount
	}
	if _, mounted := mountInfo(path); mounted || !empty(path) {
		return errDockerMount
	}
	return nil
}

// The marker alone is not sufficient. Check the installed conditions
// for all units before publishing any persistent library selection.
func dockerPolicies() error {
	if _, e := os.Lstat(dockerReady); !os.IsNotExist(e) {
		return errDockerMount
	}
	if _, e := os.Lstat("/etc/docker/daemon.json"); !os.IsNotExist(e) {
		return errors.New("检测到自定义 daemon.json，不能保证镜像与运行目录。请先核对专用主机配置")
	}
	for _, unit := range []string{"docker.service", "docker.socket", "containerd.service"} {
		f := "/etc/systemd/system/" + unit + ".d/90-zslm-nas.conf"
		data, e := os.ReadFile(f)
		valid := e == nil && strings.Contains(string(data), "ConditionPathExists="+dockerReady+"\n")
		for _, p := range dockerParts {
			valid = valid && strings.Contains(string(data), "ConditionPathIsMountPoint="+p.dest+"\n")
		}
		if unit == "docker.service" {
			valid = valid && strings.Contains(string(data), "EnvironmentFile="+dockerReady+"\n")
		}
		if unit == "docker.socket" {
			valid = valid && strings.Contains(string(data), "[Socket]\nRemoveOnStop=yes\n")
		}
		if !valid {
			return errors.New("Docker 挂载保护策略缺失，请核对作死Nas 安装")
		}
	}
	return nil
}
func (m *Machine) engineInactive(ctx context.Context, unit string) bool {
	state, err := m.r.run(ctx, 6*time.Second, nil, systemctl, "show", "--property=ActiveState", "--value", unit)
	return err == nil && slices.Contains([]string{"inactive", "failed"}, strings.TrimSpace(string(state)))
}

func (m *Machine) newLibraryAllowed(ctx context.Context) error {
	if err := dockerPolicies(); err != nil {
		return err
	}
	if _, e := os.Lstat("/run/docker.sock"); !os.IsNotExist(e) {
		return errDockerMount
	}
	for _, u := range []string{"docker.service", "docker.socket", "containerd.service"} {
		if !m.engineInactive(ctx, u) {
			return errDockerMount
		}
	}
	for _, p := range dockerParts {
		if err := dockerDestination(p.dest); err != nil {
			return err
		}
	}
	return nil
}

func (l dockerLibrary) bind(path string) error {
	if err := dockerPolicies(); err != nil {
		return err
	}
	if e := os.Mkdir(filepath.Dir(dockerReady), 0700); e != nil && !os.IsExist(e) {
		return e
	}
	if _, err := memberStat("/run", filepath.Dir(dockerReady)); err != nil {
		return errDockerMount
	}
	for _, p := range dockerParts {
		if sameMount(filepath.Join(path, p.name), p.dest) {
			continue
		}
		if e := dockerDestination(p.dest); e != nil {
			return e
		}
	}
	for _, p := range dockerParts {
		src := filepath.Join(path, p.name)
		if !sameMount(src, p.dest) {
			if e := syscall.Mount(src, p.dest, "", syscall.MS_BIND, ""); e != nil {
				return e
			}
		}
		// Only the private engine tree needs to execute layers. The
		// public pool mount and the pull worker retain noexec.
		flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_BIND | syscall.MS_REMOUNT)
		if p.dest != docker.EngineDir {
			flags |= syscall.MS_NOEXEC
		}
		if e := syscall.Mount("", p.dest, "", flags, ""); e != nil {
			return e
		}
		if !sameMount(src, p.dest) {
			return errDockerMount
		}
	}
	return secure.CreateOnce(dockerReady, []byte(l.environment()))
}
func (l dockerLibrary) unbind(path string) error {
	for i := len(dockerParts) - 1; i >= 0; i-- {
		p := dockerParts[i]
		if _, ok := mountInfo(p.dest); !ok {
			continue
		}
		if !sameMount(filepath.Join(path, p.name), p.dest) {
			return errDockerMount
		}
		if err := syscall.Unmount(p.dest, 0); err != nil {
			return errors.New("Docker 目录仍被占用，未解除存储绑定")
		}
	}
	return nil
}
func (m *Machine) startLibrary(ctx context.Context, l dockerLibrary) error {
	path, err := m.libraryPath(l)
	if err != nil {
		return err
	}
	if !l.bound(path) {
		if !m.engineInactive(ctx, "docker.service") || !m.engineInactive(ctx, "containerd.service") {
			return errDockerMount
		}
		if _, e := os.Lstat("/run/docker.sock"); !os.IsNotExist(e) {
			return errDockerMount
		}
		if err = l.bind(path); err != nil {
			if _, e := os.Lstat(dockerReady); os.IsNotExist(e) {
				_ = l.unbind(path)
			}
			return err
		}
	}
	if !l.bound(path) {
		return errDockerMount
	}
	if err = m.engineCtl(ctx, "start", "docker.service"); err != nil {
		return err
	}
	return m.engineCtl(ctx, "is-active", "--quiet", "docker.service")
}

func (m *Machine) stopLibrary(ctx context.Context, l dockerLibrary, protect bool) error {
	// Withdraw permission to start before stopping docker.socket. The
	// safety gate must remain closed during partial cleanup or a crash.
	ready, e := os.ReadFile(dockerReady)
	if e == nil {
		if string(ready) != l.environment() {
			return errDockerMount
		}
		if e = os.Remove(dockerReady); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	path, issue := l.verify(filepath.Join(m.volumes, l.Pool))
	matched := false
	for _, part := range dockerParts {
		if _, ok := mountInfo(part.dest); !ok {
			continue
		}
		if issue == nil && sameMount(filepath.Join(path, part.name), part.dest) {
			matched = true
		} else if ready == nil || !protect {
			// A foreign mount predating an unsuccessful activation does
			// not grant permission to stop another daemon or unmount it.
			return errDockerMount
		}
	}
	if !matched && ready == nil {
		return nil
	}
	if issue != nil && !protect {
		return issue
	}
	if e = m.engineCtl(ctx, "stop", "docker.service", "docker.socket", "containerd.service"); e != nil {
		return e
	}
	if issue != nil {
		return issue
	}
	if m.docker.Pulling() {
		return errDockerBusy
	}
	return l.unbind(path)
}

// Release is a two-phase operation. Persist the explicit authorization
// before detaching the directory. A crash never reopens a partly erased
// library. Only an administrator may retry, on the original mounted pool.
func (m *Machine) dropLibrary(s librarySet, l dockerLibrary) error {
	if s.Active != "" || s.Removing != l.Key || s.validate() != nil {
		return errLibrary
	}
	point, err := m.appRoot(l.Location)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(dockerReady); !os.IsNotExist(err) {
		return errDockerMount
	}
	for _, part := range dockerParts {
		if _, ok := mountInfo(part.dest); ok {
			return errDockerMount
		}
	}
	if err = l.releaseFiles(point); err != nil {
		return err
	}
	if err = os.Remove(filepath.Join(m.db, "docker-registry-"+l.Key+".json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	s.Libraries = slices.DeleteFunc(s.Libraries, func(v dockerLibrary) bool { return v.Key == l.Key })
	s.Removing = ""
	return m.saveLibraries(s)
}

func (l dockerLibrary) releaseFiles(point string) error {
	if !secure.Hex(l.Key, 32) || l.Root == 0 {
		return errLibrary
	}
	parent, err := systemDir(point, false, "docker")
	if err != nil {
		return err
	}
	path, trash := filepath.Join(parent, l.Key), filepath.Join(parent, ".release-"+l.Key)
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil || checkMediaMountTable(string(b), map[string]bool{parent: true}) != nil {
		return errDockerMount
	}
	if _, e := os.Lstat(path); e == nil {
		if _, err = l.verify(point); err != nil {
			return err
		}
		if _, err = os.Lstat(trash); !os.IsNotExist(err) {
			return errLibrary
		}
		if err = os.Rename(path, trash); err != nil {
			return err
		}
		if err = syncLibraryDir(parent); err != nil {
			return err
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if _, e := os.Lstat(trash); e == nil {
		if n, err := memberStat(parent, trash); err != nil || n != l.Root {
			return errLibrary
		}
		if err = os.RemoveAll(trash); err != nil {
			return err
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return syncLibraryDir(parent)
}

func (m *Machine) changeLibrary(ctx context.Context, r Request, s librarySet, view docker.Storage) error {
	if !secure.Same(r.Token, view.Token) || r.Token == "" {
		return docker.ErrChanged
	}
	if m.docker.Pulling() {
		return errDockerBusy
	}
	if pending, ok := s.find(s.Removing); ok {
		if r.Action != "library-release" || r.Name != pending.Pool || r.Confirm != "RELEASE "+pending.Pool {
			return errLibrary
		}
		return m.dropLibrary(s, pending)
	}
	if _, e := os.Stat("/usr/sbin/dockerd"); e != nil {
		return errors.New("请先安装 Docker")
	}
	l, active := s.active()
	switch r.Action {
	case "library-on":
		if r.Name != view.Target || r.Name == "" {
			return docker.ErrChanged
		}
		if active && view.Target != l.Pool {
			return errors.New("请先停止容器并停用现有库，原有数据会保留")
		}
		if !active {
			if !slices.ContainsFunc(s.Libraries, func(previous dockerLibrary) bool { return previous.Pool == r.Name }) {
				if e := m.newLibraryAllowed(ctx); e != nil {
					return e
				}
			}
			var e error
			l, e = m.selectLibrary(&s)
			if e != nil {
				return e
			}
			s.Active = l.Key
			if e = m.saveLibraries(s); e != nil {
				return e
			}
		}
		return m.startLibrary(ctx, l)
	case "library-off", "library-release":
		discard := r.Action == "library-release"
		if !active || r.Name != l.Pool {
			return docker.ErrChanged
		}
		if discard && (!view.Ready || r.Confirm != "RELEASE "+l.Pool) {
			return errLibrary
		}
		if view.Ready && (discard || !m.engineInactive(ctx, "docker.service")) {
			h := docker.Host{DB: m.db, Library: l.Key, Driver: l.Driver}
			if e := h.CanClose(ctx, discard); e != nil {
				return e
			}
		}
		if e := m.stopLibrary(ctx, l, false); e != nil {
			return e
		}
		s.Active = ""
		if discard {
			s.Removing = l.Key
			if e := m.saveLibraries(s); e != nil {
				return e
			}
			return m.dropLibrary(s, l)
		}
		return m.saveLibraries(s)
	}
	return docker.ErrChanged
}

// An agent restart can observe Docker binds on a still-mounted single
// disk. Only the exact verified subdirectories are allowed in addition
// to the unique registered pool mount, never an unrelated host mount.
func (m *Machine) allowedSingleMounts(v Volume, mounts []string) bool {
	if len(mounts) == 0 {
		return true
	}
	root := filepath.Join(m.volumes, v.Name)
	if len(mounts) == 1 {
		return mounts[0] == root
	}
	libs, err := m.libraries()
	if err != nil {
		return false
	}
	l, ok := libs.active()
	if !ok || l.Pool != v.Name || l.Registration != v.RegistrationID() {
		return false
	}
	path, err := l.verify(root)
	if err != nil || !l.bound(path) {
		return false
	}
	seen := map[string]bool{}
	for _, entry := range mounts {
		if seen[entry] || entry != root && !slices.ContainsFunc(dockerParts[:], func(p dockerPart) bool {
			return p.dest == entry
		}) {
			return false
		}
		seen[entry] = true
	}
	return seen[root]
}
