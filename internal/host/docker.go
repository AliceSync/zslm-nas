package host

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func (m *Machine) manageDocker(ctx context.Context, r Request) (Reply, error) {
	libraryAction := slices.Contains([]string{"library-on", "library-off", "library-release"}, r.Action)
	var opts docker.Request
	if r.Action != "" {
		if r.Owner == "" || !libraryAction && r.Docker == nil || libraryAction && r.Docker != nil {
			return Reply{}, os.ErrPermission
		}
		if !libraryAction {
			opts = *r.Docker
		}
	}
	if libraryAction || slices.Contains([]string{"pull", "create", "remove", "restart", "start", "unpause", "auto-on", "forget", "purge"}, r.Action) {
		if err := m.storageOps.enter(ctx); err != nil {
			return Reply{}, err
		}
		defer m.storageOps.leave()
	}
	if libraryAction {
		if !m.dockerMu.TryLock() {
			return Reply{}, errDockerBusy
		}
		defer m.dockerMu.Unlock()
	} else {
		if !m.dockerMu.TryRLock() {
			// Boot, protection and library changes own an exclusive lease.
			// Report the transition without publishing stale object IDs,
			// capacity or a usable token, and never queue a mutation.
			if r.Action == "" {
				return Reply{Docker: &docker.Status{Storage: &docker.Storage{Busy: true}}}, nil
			}
			return Reply{}, errDockerBusy
		}
		defer m.dockerMu.RUnlock()
	}
	all, e := m.records()
	if e != nil {
		return Reply{}, e
	}
	libs, e := m.libraries()
	if e != nil {
		return Reply{}, e
	}
	state := m.libraryView(libs, all)
	if libraryAction {
		if e = m.changeLibrary(ctx, r, libs, state); e != nil {
			return Reply{}, e
		}
		m.docker.ResetJobs()
		libs, e = m.libraries()
		if e != nil {
			return Reply{}, e
		}
		state = m.libraryView(libs, all)
		r.Action = ""
	}
	target := m.dockerTarget(all, libs)
	if !state.Ready {
		if r.Action != "" {
			return Reply{}, errors.New("请选择并启用 Docker 存储池，再操作运行库")
		}
		st, err := target.Offline()
		st.Storage = &state
		return Reply{Docker: &st}, err
	}
	var network netcfg.Profile
	if r.Action == "pull" {
		if !m.routeMu.TryLock() {
			return Reply{}, errors.New("网络设置正在变更，请稍后再试")
		}
		defer m.routeMu.Unlock()
		settings, e := m.appliance.Do(ctx, appliance.Request{Action: "proxy", User: "system"})
		if e != nil {
			return Reply{}, e
		}
		if settings.TrialID != "" {
			return Reply{}, errors.New("请先确认或还原网络设置，再拉取镜像")
		}
		network = settings.Settings.NetworkProfile().For(netcfg.Docker)
	}
	st, e := m.docker.Do(ctx, target, r.Action, r.Token, opts, network)
	st.Storage = &state
	if space, err := docker.StorageSpace(); err == nil {
		state.Space = &space
	} else {
		state.Warning = "不能核对运行库剩余容量，已阻止新增分配"
	}
	return Reply{Docker: &st}, e
}

func (m *Machine) dockerTarget(volumes []Volume, libs librarySet) docker.Host {
	m.fw.mu.Lock()
	ports := m.managementPorts()
	m.fw.mu.Unlock()
	target := docker.Host{DB: m.db, Root: m.volumes, Protected: ports, Pools: map[string]string{}}
	if id := field("/proc/sys/kernel/random/boot_id"); uuid.MatchString(id) {
		target.Boot = secure.Digest(id)
	}
	if l, on := libs.active(); on {
		target.Library = l.Key
		target.Driver = l.Driver
	}
	for _, p := range volumes {
		if p.Mounted && p.IdentityIssue == "" && p.Protection == "" && p.FSID != "" {
			target.Pools[p.Name] = p.RegistrationID()
		}
	}
	return target
}

func (m *Machine) restoreContainers(ctx context.Context) {
	if _, err := os.Stat("/usr/sbin/dockerd"); err != nil {
		return
	}
	target, e := func() (docker.Host, error) {
		if e := m.storageOps.enter(ctx); e != nil {
			return docker.Host{}, e
		}
		defer m.storageOps.leave()
		m.dockerMu.Lock()
		defer m.dockerMu.Unlock()
		s, e := m.libraries()
		if e != nil {
			return docker.Host{}, e
		}
		l, ok := s.active()
		if !ok {
			return docker.Host{}, nil
		}
		path, e := m.libraryPath(l)
		if e != nil {
			return docker.Host{}, e
		}
		if !l.bound(path) {
			if e = m.engineCtl(ctx, "is-enabled", "--quiet", "docker.service"); e != nil {
				return docker.Host{}, nil
			}
			if e = m.startLibrary(ctx, l); e != nil {
				return docker.Host{}, e
			}
		}
		m.docker.CleanInterrupted()
		list, e := m.records()
		if e != nil {
			return docker.Host{}, e
		}
		return m.dockerTarget(list, s), nil
	}()
	if e != nil {
		log.Printf("Docker storage: %v", e)
		return
	}
	if target.Library == "" {
		return
	}
	pending, e := target.Pending()
	if e != nil {
		log.Printf("Docker startup list: %v", e)
		return
	}
	if len(pending) == 0 {
		return
	}
	// Don't order the Web or storage services after Docker, or wake a
	// disabled daemon. Only give a starting engine a bounded grace period.
	ready, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	for {
		if _, e := m.r.run(ready, 4*time.Second, nil, "/usr/bin/systemctl", "is-active", "--quiet", "docker.service"); e == nil {
			break
		}
		select {
		case <-ready.Done():
			log.Printf("Docker 未就绪，已跳过 %d 个容器的开机启动", len(pending))
			return
		case <-time.After(3 * time.Second):
		}
	}
	for _, id := range pending {
		if ctx.Err() != nil {
			return
		}
		err := func() error {
			if err := m.storageOps.enter(ctx); err != nil {
				return err
			}
			defer m.storageOps.leave()
			list, e := m.records()
			if e != nil {
				return e
			}
			s, e := m.libraries()
			if e != nil || s.Active != target.Library || !m.libraryView(s, list).Ready {
				return errLibrary
			}
			return m.docker.StartOnBoot(ctx, m.dockerTarget(list, s), id)
		}()
		if err != nil {
			log.Printf("Docker 开机启动 %s 失败: %v", id[:12], err)
		} else {
			log.Printf("Docker 开机启动检查 %s 完成", id[:12])
		}
	}
}
