package docker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/appliance"
)

// Both are verified bind mounts from the same pool, never fallback directories.
const EngineDir = "/var/lib/docker"
const RuntimeDir = "/var/lib/containerd"
const PullDir = cache

func StorageSpace() (appliance.SystemSpace, error) {
	var z appliance.SystemSpace
	a, err := os.Lstat(EngineDir)
	if err != nil || !a.IsDir() {
		return z, os.ErrPermission
	}
	for _, dir := range []string{RuntimeDir, PullDir} {
		b, e := os.Lstat(dir)
		if e != nil || !b.IsDir() || a.Sys().(*syscall.Stat_t).Dev != b.Sys().(*syscall.Stat_t).Dev {
			return z, os.ErrPermission
		}
	}
	z, err = appliance.SystemVolume(EngineDir)
	z.Reserved = 1 << 30
	z.Available = max(0, z.Free-z.Reserved)
	return z, err
}

// VolumeLocations returns only information needed by storage management,
// without starting the daemon or disclosing environment variables.
func (h Host) VolumeLocations() ([]VolumeLocation, error) {
	r, e := h.read()
	if e != nil {
		return nil, e
	}
	out := make([]VolumeLocation, 0, len(r.Volumes))
	for _, v := range r.Volumes {
		out = append(out, VolumeLocation{v.Pool, v.Name, v.Registration})
	}
	return out, nil
}

type VolumeLocation struct{ Pool, Name, Registration string }

func (h Host) Offline() (Status, error) {
	s, err := h.read()
	if err != nil {
		return Status{}, err
	}
	return s.status(h), nil
}
func (e engine) checkLibrary(ctx context.Context, driver string) error {
	var info struct{ DockerRootDir, Driver string }
	if err := e.do(ctx, "GET", "/info", nil, &info); err != nil {
		return err
	}
	if info.DockerRootDir != EngineDir || info.Driver != driver {
		return errors.New("Docker 的实际数据目录或存储驱动与登记不符，停止访问")
	}
	return nil
}

// Check both the engine (including objects installed by an administrator)
// and our own registry. Never silently discard an inactive container or
// an unreferenced image when releasing a library.
func (h Host) CanClose(ctx context.Context, discard bool) error {
	s, err := h.read()
	if err != nil {
		return err
	}
	e := connect()
	if err := e.checkLibrary(ctx, h.Driver); err != nil {
		return err
	}
	list, err := e.inventory(ctx)
	if err != nil {
		return err
	}
	for _, v := range list.Containers {
		switch v.State {
		case "created", "exited", "dead":
		default:
			return errors.New("请先停止所有容器，包括已暂停和正在重启的容器")
		}
	}
	if !discard {
		return nil
	}
	if len(list.Containers)+len(list.Images)+len(s.Managed)+len(s.Volumes) > 0 {
		return errors.New("请先移除库中所有容器、镜像和专属卷")
	}
	var mounts struct{ Volumes []struct{ Name string } }
	if err := e.do(ctx, "GET", "/volumes", nil, &mounts); err != nil {
		return err
	}
	var all []struct{ ID string }
	if err := e.do(ctx, "GET", "/images/json?all=1", nil, &all); err != nil {
		return err
	}
	if len(mounts.Volumes)+len(all) > 0 {
		return fmt.Errorf("引擎仍有 %d 个 Docker 原生卷、%d 个镜像（含中间层）。请先核对并备份。暂不清理可选择「停用并保留」", len(mounts.Volumes), len(all))
	}
	return nil
}

// Protection waits for the pull worker to release open files before unmount.
func (m *Manager) Interrupt() {
	m.jobs.mu.Lock()
	defer m.jobs.mu.Unlock()
	if m.jobs.abort != nil {
		m.jobs.abort()
	}
}
