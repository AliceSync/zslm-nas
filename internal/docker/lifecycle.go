package docker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
)

var errModified = errors.New("容器的镜像、隔离配置、端口或挂载已由外部修改，请先核对 Docker 配置")

type engineConfig struct {
	ID, Image string
	Config    struct {
		User   string
		Labels map[string]string
	}
	HostConfig struct {
		NetworkMode                             string
		ReadonlyRootfs, Privileged              bool
		CapDrop, CapAdd, SecurityOpt, Binds     []string
		Memory, MemorySwap, NanoCPUs, PidsLimit int64
		RestartPolicy                           struct{ Name string }
		PortBindings                            map[string][]struct{ HostIP, HostPort string }
	}
	Mounts []struct {
		Type, Source, Destination, Propagation string
		RW                                     bool
	}
	NetworkSettings struct{ Networks map[string]any }
}

// A container ID alone doesn't protect against out-of-band engine updates.
// Recheck the effective configuration before allowing it to run.
func (v engineConfig) verify(id string, c managed, paths []string) error {
	x := c.Spec
	h := v.HostConfig
	if v.ID != id || c.ID != "" && c.ID != id || v.Image != x.Image || v.Config.Labels[label] != c.Marker ||
		v.Config.User != fmt.Sprintf("%d:%d", x.UID, x.UID) || h.NetworkMode != x.Network ||
		h.Privileged || !h.ReadonlyRootfs || len(h.CapAdd) > 0 || !slices.Contains(h.CapDrop, "ALL") ||
		len(h.SecurityOpt) != 1 || !slices.Contains([]string{"no-new-privileges:true", "no-new-privileges", "no-new-privileges=true"}, h.SecurityOpt[0]) ||
		h.RestartPolicy.Name != "no" || h.Memory != int64(x.Memory)<<20 || h.MemorySwap != h.Memory || h.PidsLimit != 256 || h.NanoCPUs != int64(x.CPU)*1e9 ||
		len(h.Binds) > 0 || len(v.Mounts) != len(x.Mounts) || len(paths) != len(x.Mounts) {
		return errModified
	}
	for n := range v.NetworkSettings.Networks {
		if n != x.Network {
			return errModified
		}
	}
	for i, m := range x.Mounts {
		n := slices.IndexFunc(v.Mounts, func(j struct {
			Type, Source, Destination, Propagation string
			RW                                     bool
		}) bool {
			return j.Destination == m.Target
		})
		if n < 0 {
			return errModified
		}
		a := v.Mounts[n]
		if a.Type != "bind" || a.Source != paths[i] || a.RW == m.ReadOnly || a.Propagation != "rprivate" {
			return errModified
		}
	}
	assigned := map[string]bool{}
	for k, items := range h.PortBindings {
		for _, binding := range items {
			key := k + "/" + net.JoinHostPort(binding.HostIP, binding.HostPort)
			if assigned[key] {
				return errModified
			}
			assigned[key] = true
		}
	}
	if len(assigned) != len(x.Ports) {
		return errModified
	}
	for _, p := range x.Ports {
		host := "127.0.0.1"
		if p.LAN {
			host = "0.0.0.0"
		}
		if !assigned[p.key()+"/"+net.JoinHostPort(host, strconv.Itoa(p.Host))] {
			return errModified
		}
	}
	return nil
}
func (e engine) validateStart(ctx context.Context, id string, c managed, paths []string) error {
	var v engineConfig
	if !validID.MatchString(id) {
		return ErrChanged
	}
	if err := e.do(ctx, "GET", "/containers/"+id+"/json", nil, &v); err != nil {
		return err
	}
	return v.verify(id, c, paths)
}

// Pending never opens the engine socket. Merely checking for an opt-in
// should not activate docker.socket on a NAS with no managed containers.
func (h Host) Pending() ([]string, error) {
	if !validID.MatchString(h.Boot) {
		return nil, ErrChanged
	}
	s, err := h.read()
	if err != nil {
		return nil, err
	}
	var pending []string
	for _, v := range s.Managed {
		if v.Boot != "" && v.Boot != h.Boot {
			pending = append(pending, v.ID)
		}
	}
	return pending, nil
}

// StartOnBoot runs once per boot after pool restoration and an active engine.
// Persist the attempt before starting. Neither an agent restart nor a manual
// stop may cause the container to be started a second time.
func (m *Manager) StartOnBoot(ctx context.Context, h Host, id string) error {
	if !validID.MatchString(h.Boot) || !validID.MatchString(id) {
		return ErrChanged
	}
	if err := m.enter(ctx, 10*time.Second); err != nil {
		return err
	}
	defer m.leave()
	s, err := h.read()
	if err != nil {
		return err
	}
	if h.Library != "" {
		if err := connect().checkLibrary(ctx, h.Driver); err != nil {
			return err
		}
	}
	for i, c := range s.Managed {
		if c.ID != id || c.Boot == "" || c.Boot == h.Boot {
			continue
		}
		s.Managed[i].Boot = h.Boot
		if err = h.save(&s); err != nil {
			return err
		}
		return h.modify(ctx, connect(), &s, "start", id)
	}
	return nil
}

// StopPool is called under the storage gate, which excludes all changes of
// membership and starts. Use a fresh atomic snapshot to avoid waiting on UI
// calls while hardware has reported a failure. Never stop external containers.
func (h Host) StopPool(ctx context.Context, pool string) error {
	s, err := h.read()
	if err != nil {
		return err
	}
	e := connect()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	failures := make(chan error, len(s.Managed))
	for _, c := range s.Managed {
		if !slices.ContainsFunc(c.Spec.Mounts, func(m Mount) bool { return m.Pool == pool }) {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Go(func() {
			defer func() { <-slots }()
			if c.ID == "" {
				failures <- ErrChanged
				return
			}
			if err := e.check(ctx, c.ID, c.Marker); err != nil {
				failures <- err
				return
			}
			if err := e.do(ctx, "POST", "/containers/"+c.ID+"/stop?t=5", nil, nil); err != nil {
				failures <- err
				return
			}
			log.Printf("Docker %s stopped for protection of %s", c.Spec.Name, pool)
		})
	}
	wg.Wait()
	close(failures)
	if err := <-failures; err != nil {
		return err
	}
	return nil
}

type Usage struct {
	At       time.Time `json:"at"`
	CPU      float64   `json:"cpu"`
	CPUKnown bool      `json:"cpuKnown"`
	Used     uint64    `json:"used"`
	Limit    uint64    `json:"limit"`
	PIDs     uint64    `json:"pids"`
	Received uint64    `json:"received"`
	Sent     uint64    `json:"sent"`
}
type cpuSample struct {
	Usage struct {
		Total uint64 `json:"total_usage"`
	} `json:"cpu_usage"`
	System uint64 `json:"system_cpu_usage"`
	Cores  uint64 `json:"online_cpus"`
}

func (e engine) usage(ctx context.Context, id string) (*Usage, error) {
	if !validID.MatchString(id) {
		return nil, errBad
	}
	var v struct {
		ID       string
		Read     time.Time
		CPU      cpuSample                     `json:"cpu_stats"`
		Before   cpuSample                     `json:"precpu_stats"`
		Memory   struct{ Usage, Limit uint64 } `json:"memory_stats"`
		PIDs     struct{ Current uint64 }      `json:"pids_stats"`
		Networks map[string]struct {
			RX uint64 `json:"rx_bytes"`
			TX uint64 `json:"tx_bytes"`
		}
	}
	if err := e.do(ctx, "GET", "/containers/"+id+"/stats?stream=false", nil, &v); err != nil {
		return nil, err
	}
	if v.ID != id || v.Read.IsZero() {
		return nil, errEndpoint
	}
	u := &Usage{At: v.Read, Used: v.Memory.Usage, Limit: v.Memory.Limit, PIDs: v.PIDs.Current}
	for _, n := range v.Networks {
		u.Received += n.RX
		u.Sent += n.TX
	}
	if v.Before.System > 0 && v.CPU.System > v.Before.System && v.CPU.Usage.Total >= v.Before.Usage.Total && v.CPU.Cores > 0 {
		u.CPUKnown = true
		u.CPU = float64(v.CPU.Usage.Total-v.Before.Usage.Total) / float64(v.CPU.System-v.Before.System) * float64(v.CPU.Cores) * 100
	}
	return u, nil
}
