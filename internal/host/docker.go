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
	var opts docker.Request
	if r.Action != "" {
		if r.Owner == "" || r.Docker == nil {
			return Reply{}, os.ErrPermission
		}
		opts = *r.Docker
	}
	if slices.Contains([]string{"create", "remove", "restart", "start", "unpause", "auto-on", "forget", "purge"}, r.Action) {
		if err := m.storageOps.enter(ctx); err != nil {
			return Reply{}, err
		}
		defer m.storageOps.leave()
	}
	target, e := m.dockerTarget()
	if e != nil && slices.Contains([]string{"create", "restart", "start", "unpause", "auto-on", "purge"}, r.Action) {
		return Reply{}, e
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
	space, _ := appliance.SystemVolume(m.db)
	return Reply{Docker: &st, Space: &space}, e
}

func (m *Machine) dockerTarget() (docker.Host, error) {
	m.fw.mu.Lock()
	ports := m.managementPorts()
	m.fw.mu.Unlock()
	target := docker.Host{DB: m.db, Root: m.volumes, Protected: ports, Pools: map[string]string{}}
	if id := field("/proc/sys/kernel/random/boot_id"); uuid.MatchString(id) {
		target.Boot = secure.Digest(id)
	}
	volumes, e := m.records()
	if e != nil {
		return target, e
	}
	for _, p := range volumes {
		if p.Mounted && p.IdentityIssue == "" && p.Protection == "" && p.FSID != "" {
			target.Pools[p.Name] = p.FSID
		}
	}
	return target, nil
}

func (m *Machine) restoreContainers(ctx context.Context) {
	if _, err := os.Stat("/usr/sbin/dockerd"); err != nil {
		return
	}
	target, e := m.dockerTarget()
	if e != nil {
		log.Printf("Docker storage: %v", e)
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
			h, e := m.dockerTarget()
			if e != nil {
				return e
			}
			return m.docker.StartOnBoot(ctx, h, id)
		}()
		if err != nil {
			log.Printf("Docker 开机启动 %s 失败: %v", id[:12], err)
		} else {
			log.Printf("Docker 开机启动检查 %s 完成", id[:12])
		}
	}
}
