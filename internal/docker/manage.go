package docker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Manager struct {
	once sync.Once
	gate chan struct{}
	jobs transfers
}

// Serialize engine changes with inventory reads. In particular the first
// status request after boot should not fail merely for overlapping a start.
// Recheck the submitted revision only after admission, before changing state.
func (m *Manager) enter(ctx context.Context, budget time.Duration) error {
	m.once.Do(func() { m.gate = make(chan struct{}, 1) })
	if err := ctx.Err(); err != nil {
		return err
	}
	t := time.NewTimer(budget)
	defer t.Stop()
	select {
	case m.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			m.leave()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return errors.New("Docker 正在处理其他操作，请稍后刷新")
	}
}

func (m *Manager) leave() { <-m.gate }

// Pulling covers both the remote transfer and Docker's local import.
func (m *Manager) Pulling() bool {
	m.jobs.mu.Lock()
	defer m.jobs.mu.Unlock()
	return m.jobs.abort != nil
}

func (m *Manager) ResetJobs() {
	m.jobs.mu.Lock()
	defer m.jobs.mu.Unlock()
	if m.jobs.abort == nil {
		m.jobs.recent = nil
	}
}

func (s registry) status(h Host) Status {
	list, _ := registries(s.Custom)
	out := Status{Sources: list, Locked: len(defaults), Token: h.token(s)}
	for name := range h.Pools {
		out.Pools = append(out.Pools, name)
	}
	slices.Sort(out.Pools)
	for _, v := range s.Volumes {
		v.InUse = s.attached(v)
		out.Volumes = append(out.Volumes, v.Volume)
	}
	if st, e := os.Stat("/usr/sbin/dockerd"); e == nil && st.Mode().IsRegular() {
		out.Installed = true
	}
	if st, e := os.Stat(pullProgram); e == nil && st.Mode().IsRegular() {
		out.Fetch = true
	}
	return out
}
func (s registry) match(id, marker string) int {
	if !validID.MatchString(id) || !validID.MatchString(marker) {
		return -1
	}
	return slices.IndexFunc(s.Managed, func(v managed) bool { return v.Marker == marker && (v.ID == id || v.ID == "") })
}
func (s registry) populate(out *Status, list inventory) {
	refs := map[string]bool{}
	for _, v := range list.Containers {
		refs[v.ImageID] = true
		if !validID.MatchString(v.ID) {
			continue
		}
		c := Container{ID: v.ID, State: v.State, Status: v.Status, Image: v.ImageID, Name: v.ID[:12]}
		if len(v.Names) > 0 {
			c.Name = strings.TrimPrefix(v.Names[0], "/")
		}
		if n := s.match(v.ID, v.Labels[label]); n >= 0 {
			x := s.Managed[n].Spec
			c.Managed = true
			c.Auto = s.Managed[n].Boot != ""
			c.Name = x.Name
			c.CPU = x.CPU
			c.Memory = x.Memory
			c.Network = x.Network
			c.Ports = x.Ports
			c.Mounts = x.Mounts
		}
		out.Containers = append(out.Containers, c)
	}
	for _, v := range s.Managed {
		if !slices.ContainsFunc(out.Containers, func(c Container) bool { return c.Managed && v.Spec.Name == c.Name }) {
			out.Containers = append(out.Containers, Container{Name: v.Spec.Name, ID: v.Marker, Managed: true, State: "missing", Image: v.Spec.Image, Mounts: v.Spec.Mounts})
		}
	}
	for _, im := range list.Images {
		if imageID(im.ID) {
			out.Images = append(out.Images, Image{ID: im.ID, Tags: im.RepoTags, Digests: im.RepoDigests, Bytes: im.Size, Created: im.Created, InUse: refs[im.ID]})
		}
	}
}
func (h Host) create(ctx context.Context, e engine, s *registry, spec Spec) error {
	if err := spec.validate(h.Protected); err != nil {
		return err
	}
	if len(s.Managed) >= 128 || slices.ContainsFunc(s.Managed, func(c managed) bool { return c.Spec.Name == spec.Name }) {
		return errors.New("容器名称已存在，或数量已达 128 个")
	}
	d, err := e.image(ctx, spec.Image)
	if err != nil {
		return err
	}
	if d.Arch != runtime.GOARCH {
		return errors.New("镜像架构与本机不相符")
	}
	for _, p := range d.Mounts {
		if !slices.ContainsFunc(spec.Mounts, func(m Mount) bool { return m.Target == p }) {
			return fmt.Errorf("镜像声明了卷 %q，请显式分配专属卷", p)
		}
	}
	allocation, err := appliance.LockAllocation(h.DB)
	if err != nil {
		return err
	}
	defer allocation.Close()
	space, err := StorageSpace()
	if err != nil || space.Available < 64<<20 {
		return errors.New("Docker 存储池空间不足，请保留至少 1 GiB 空间")
	}
	paths, err := h.paths(s, spec, true)
	if err != nil {
		return err
	}
	meta := managed{Spec: spec, Marker: secure.Random(32)}
	meta.Spec.Env = nil
	meta.Spec.Args = nil
	s.Managed = append(s.Managed, meta)
	// Persist before talking to the daemon. Even an interrupted create keeps
	// the associated pool protected. A lost response is reconciled by marker.
	if err = h.save(s); err != nil {
		return err
	}
	id, err := e.create(ctx, spec, meta.Marker, paths)
	if err != nil {
		return err
	}
	s.Managed[len(s.Managed)-1].ID = id
	return h.save(s)
}
func (h Host) modify(ctx context.Context, e engine, s *registry, action, id string) error {
	if !validID.MatchString(id) {
		return errBad
	}
	for i, c := range s.Managed {
		if c.ID != "" && c.ID != id || e.check(ctx, id, c.Marker) != nil {
			continue
		}
		if action == "remove" {
			if err := e.do(ctx, "DELETE", "/containers/"+id+"?v=0&force=0", nil, nil); err != nil {
				return err
			}
			s.Managed = slices.Delete(s.Managed, i, i+1)
			return h.save(s)
		}
		if action == "auto-off" {
			s.Managed[i].Boot = ""
			return h.save(s)
		}
		if action == "start" || action == "restart" || action == "unpause" || action == "auto-on" {
			if err := c.Spec.validate(h.Protected); err != nil {
				return err
			}
			paths, err := h.paths(s, c.Spec, false)
			if err != nil {
				return err
			}
			if err = e.validateStart(ctx, id, c, paths); err != nil {
				return err
			}
		}
		if action == "auto-on" || c.Boot != "" && c.Boot != h.Boot {
			if !validID.MatchString(h.Boot) {
				return errors.New("无法核对本次启动标识")
			}
			s.Managed[i].Boot, s.Managed[i].ID = h.Boot, id
			if err := h.save(s); err != nil || action == "auto-on" {
				return err
			}
		}
		if !slices.Contains([]string{"start", "stop", "restart", "pause", "unpause"}, action) {
			return errBad
		}
		if action == "stop" || action == "restart" {
			action += "?t=12"
		}
		return e.do(ctx, "POST", "/containers/"+id+"/"+action, nil, nil)
	}
	return ErrChanged
}
func (h Host) forget(ctx context.Context, e engine, s *registry, marker string) error {
	n := slices.IndexFunc(s.Managed, func(c managed) bool { return c.Marker == marker })
	if n < 0 {
		return ErrChanged
	}
	list, err := e.inventory(ctx)
	if err != nil {
		return err
	}
	for _, c := range list.Containers {
		if c.ID == s.Managed[n].ID || c.Labels[label] == marker {
			return ErrChanged
		}
	}
	s.Managed = slices.Delete(s.Managed, n, n+1)
	return h.save(s)
}
func (m *Manager) Do(ctx context.Context, h Host, action, token string, r Request, profile netcfg.Profile) (Status, error) {
	if !r.narrowed(action) {
		return Status{}, errBad
	}
	if err := m.enter(ctx, 3*time.Second); err != nil {
		return Status{}, err
	}
	defer m.leave()
	s, err := h.read()
	if err != nil {
		return Status{}, err
	}
	if action != "" && action != "logs" && action != "inspect" && action != "cancel" && !secure.Same(token, h.token(s)) {
		return Status{}, ErrChanged
	}
	e := connect()
	out := s.status(h)
	if action == "sources" {
		if _, err = registries(r.Sources); err != nil {
			return Status{}, err
		}
		s.Custom = slices.Clone(r.Sources)
		if err = h.save(&s); err != nil {
			return Status{}, err
		}
	}
	if action == "cancel" {
		if err = m.jobs.cancel(r.ID); err != nil {
			return Status{}, err
		}
	}
	var v struct{ Version string }
	if err = e.do(ctx, "GET", "/version", nil, &v); err != nil {
		if action != "" && action != "sources" && action != "cancel" {
			return Status{}, err
		}
		out = s.status(h)
		out.Notice = err.Error()
		out.Jobs = m.jobs.list()
		return out, nil
	}
	if h.Library != "" {
		if err = e.checkLibrary(ctx, h.Driver); err != nil {
			return Status{}, err
		}
	}
	switch action {
	case "", "sources", "cancel":
	case "pull":
		if !out.Fetch {
			return Status{}, errors.New("请先安装 Debian 的 skopeo 软件包")
		}
		ref, err := r.reference(out.Sources)
		if err != nil {
			return Status{}, err
		}
		if err = m.jobs.start(h.DB, profile, r, ref, e); err != nil {
			return Status{}, err
		}
	case "create":
		if err = h.create(ctx, e, &s, *r.Create); err != nil {
			return Status{}, err
		}
	case "start", "stop", "restart", "pause", "unpause", "remove", "auto-on", "auto-off":
		if err = h.modify(ctx, e, &s, action, r.ID); err != nil {
			return Status{}, err
		}
	case "forget":
		if err = h.forget(ctx, e, &s, r.ID); err != nil {
			return Status{}, err
		}
	case "purge":
		if err = h.purge(&s, r.ID); err != nil {
			return Status{}, err
		}
	case "remove-image":
		if !imageID(r.ID) {
			return Status{}, errBad
		}
		if err = e.do(ctx, "DELETE", "/images/"+r.ID+"?force=0&noprune=1", nil, nil); err != nil {
			return Status{}, err
		}
	case "inspect", "logs", "stats":
	default:
		return Status{}, errBad
	}
	out = s.status(h)
	out.Running = true
	out.Version = v.Version
	out.Jobs = m.jobs.list()
	list, err := e.inventory(ctx)
	if err != nil {
		return Status{}, err
	}
	s.populate(&out, list)
	switch action {
	case "stats":
		if !slices.ContainsFunc(out.Containers, func(c Container) bool { return c.ID == r.ID && c.Managed && c.State == "running" }) {
			return Status{}, os.ErrPermission
		}
		out.Usage, err = e.usage(ctx, r.ID)
	case "logs":
		if !slices.ContainsFunc(out.Containers, func(c Container) bool { return c.ID == r.ID && c.Managed && c.State != "missing" }) {
			return Status{}, os.ErrPermission
		}
		out.Logs, err = e.logs(ctx, r.ID)
	case "inspect":
		var details Details
		details, err = e.image(ctx, r.ID)
		out.Details = &details
	}
	return out, err
}

type transfers struct {
	mu     sync.Mutex
	recent []Progress
	abort  context.CancelFunc
}

func (q *transfers) list() []Progress {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.recent)
}
func (q *transfers) cancel(id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.abort == nil || q.recent[0].ID != id {
		return ErrChanged
	}
	if q.recent[0].Stage == "import" {
		return errors.New("Docker 正在导入，请等待引擎完成")
	}
	q.abort()
	return nil
}
func (q *transfers) start(db string, p netcfg.Profile, r Request, ref string, e engine) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.abort != nil {
		return errors.New("已有拉取任务，请等待或取消")
	}
	allocation, err := appliance.LockAllocation(db)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Minute)
	q.abort = cancel
	id := secure.Random(12)
	q.recent = append([]Progress{{ID: id, Ref: ref, Stage: "prepare", Started: time.Now().UTC(), Active: true}}, q.recent[:min(len(q.recent), 19)]...)
	go func() {
		defer cancel()
		err := pull(ctx, p, r, ref, e, func(stage string, bytes int64) error {
			q.mu.Lock()
			defer q.mu.Unlock()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			q.recent[0].Stage = stage
			q.recent[0].Bytes = bytes
			return nil
		})
		allocation.Close()
		q.mu.Lock()
		defer q.mu.Unlock()
		x := &q.recent[0]
		x.Finished = time.Now().UTC()
		x.Active = false
		q.abort = nil
		switch {
		case err == nil:
			x.Stage = "done"
		case errors.Is(ctx.Err(), context.Canceled):
			x.Stage = "canceled"
		case ctx.Err() != nil:
			x.Stage = "failed"
			x.Message = "拉取超时"
		default:
			x.Stage = "failed"
			x.Message = err.Error()
		}
		log.Printf("Docker pull %s ref=%q result=%s detail=%q", id, ref, x.Stage, x.Message)
	}()
	return nil
}
