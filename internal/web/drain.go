package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Only tracked, cancellable NAS requests can be drained. Shared services,
// guest images and external processes are never killed by a web action.
type poolStream struct {
	admission uint64
	paths     []string
	cancel    context.CancelFunc
	interrupt func()
	done      chan struct{}
}
type drainIntent struct {
	admitted uint64
	plan     host.Plan
	identity string
	pending  []string
}
type volumeIO struct {
	admitted uint64
	mu       sync.Mutex
	blocked  string
	live     map[*poolStream]bool
	// One short-lived confirmation per session, under Server.volumeMu.
	intents map[string]drainIntent
}

func (p *poolStream) uses(name string) bool {
	return name != "" && slices.ContainsFunc(p.paths, func(f string) bool { return model.Under("/"+name, f) })
}
func (c *volumeIO) enter(w http.ResponseWriter, r *http.Request, paths ...string) (*http.Request, func(), error) {
	ctx, leave, err := c.track(r.Context(), func() {
		ctrl := http.NewResponseController(w)
		switch r.Method {
		case "GET":
			_ = ctrl.SetWriteDeadline(time.Now())
		case "PUT":
			_ = ctrl.SetReadDeadline(time.Now())
		}
	}, paths...)
	if err != nil {
		return nil, nil, err
	}
	return r.WithContext(ctx), leave, nil
}

func (c *volumeIO) track(parent context.Context, interrupt func(), paths ...string) (context.Context, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &poolStream{paths: paths, done: make(chan struct{}), interrupt: interrupt}
	if p.uses(c.blocked) {
		return nil, nil, errors.New("此存储池正在卸载")
	}
	ctx, cancel := context.WithCancel(parent)
	p.cancel = cancel
	if c.live == nil {
		c.live = make(map[*poolStream]bool)
	}
	c.admitted++
	p.admission = c.admitted
	c.live[p] = true
	return ctx, func() {
		cancel()
		c.mu.Lock()
		delete(c.live, p)
		close(p.done)
		c.mu.Unlock()
	}, nil
}
func (c *volumeIO) streams(name string, block bool) (active []*poolStream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if block {
		c.blocked = name
	}
	for p := range c.live {
		if p.uses(name) {
			active = append(active, p)
		}
	}
	return active
}
func (c *volumeIO) resume() {
	c.mu.Lock()
	c.blocked = ""
	c.mu.Unlock()
}
func (c *volumeIO) stop(ctx context.Context, active []*poolStream) error {
	c.mu.Lock()
	for _, p := range active {
		if c.live[p] {
			p.cancel()
			if p.interrupt != nil {
				p.interrupt()
			}
		}
	}
	c.mu.Unlock()
	limit, done := context.WithTimeout(ctx, 8*time.Second)
	defer done()
	for _, p := range active {
		select {
		case <-p.done:
		case <-limit.Done():
			return errors.New("仍有任务没有退出，未执行卸载。请稍后再试")
		}
	}
	return nil
}
func (c *volumeIO) preview(owner, name, tag string, pending []string, now time.Time) (host.Reply, error) {
	if c.intents == nil {
		c.intents = map[string]drainIntent{}
	}
	for id, t := range c.intents {
		if !now.Before(t.plan.Expires) || id == owner {
			delete(c.intents, id)
		}
	}
	if len(c.intents) >= 64 || owner == "" || tag == "" {
		return host.Reply{}, os.ErrInvalid
	}
	p := host.Plan{Name: name, Token: secure.Random(32), Phrase: "OFFLINE " + name + " " + strings.ToUpper(secure.Random(3)), Expires: now.Add(2 * time.Minute)}
	c.mu.Lock()
	c.intents[owner] = drainIntent{admitted: c.admitted, plan: p, identity: tag, pending: slices.Clone(pending)}
	c.mu.Unlock()
	return host.Reply{Plan: &p, Text: fmt.Sprintf("当前有 %d 个文件请求、%d 项未完成的分块上传。", len(c.streams(name, false)), len(pending))}, nil
}
func (c *volumeIO) consume(v host.Request, tag string, pending []string, now time.Time) error {
	t, ok := c.intents[v.Owner]
	delete(c.intents, v.Owner)
	if !ok || !now.Before(t.plan.Expires) || v.Name != t.plan.Name || v.Confirm != t.plan.Phrase || !secure.Same(t.plan.Token, v.Token) || tag != t.identity {
		return errors.New("卸载确认已过期、输入不匹配或池身份变化，请重新检查")
	}
	// A different user's download may have started while the confirmation
	// was open. Never interrupt it on the basis of an earlier preview.
	for _, stream := range c.streams(v.Name, false) {
		if stream.admission > t.admitted {
			return errors.New("确认后出现新的文件请求，请重新核对")
		}
	}
	for _, id := range pending {
		if !slices.Contains(t.pending, id) {
			return errors.New("确认后出现了新的分块上传，请重新核对")
		}
	}
	return nil
}

// Caller serializes changes to the volume namespace and application policy.
// Never wait for a cancelled transfer with the vault lock held.
func (s *Server) volumeChange(ctx context.Context, a session, v host.Request) (out host.Reply, err error) {
	if v.Name == "" && (v.Op == "reclaim-plan" || v.Op == "reclaim") {
		if err = s.alive(a); err != nil {
			return out, err
		}
		return s.host.Do(ctx, v)
	}
	if !model.Name(v.Name) || v.Name == "local" {
		return out, os.ErrPermission
	}
	do := func(req host.Request, destroying bool) error {
		operation := s.files.ChangeVolume
		if req.Op == "unmount-check" || strings.HasSuffix(req.Op, "-plan") {
			operation = s.files.CheckVolume
		}
		return operation(v.Name, destroying, func() error {
			if e := s.alive(a); e != nil {
				return e
			}
			var e error
			out, e = s.host.Do(ctx, req)
			return e
		})
	}
	force := v.Op == "force-unmount" || v.Op == "force-unmount-plan"
	offline := force || v.Op == "unmount"
	if force {
		if e := do(host.Request{Op: "unmount-check", Name: v.Name}, false); e != nil {
			return host.Reply{}, e
		}
		if v.Op == "force-unmount-plan" {
			return s.ioGate.preview(a.ID, v.Name, out.Text, s.uploads.PendingVolume(v.Name, false), time.Now())
		}
	}
	streams := s.ioGate.streams(v.Name, true)
	defer s.ioGate.resume()
	pending := s.uploads.PendingVolume(v.Name, false)
	if force {
		if e := s.ioGate.consume(v, out.Text, pending, time.Now()); e != nil {
			return host.Reply{}, e
		}
		if e := s.ioGate.stop(ctx, streams); e != nil {
			return host.Reply{}, e
		}
		// A begin request already past admission may just have returned an ID.
		for _, id := range s.uploads.PendingVolume(v.Name, false) {
			if !slices.Contains(pending, id) {
				return host.Reply{}, errors.New("上传清单已变化，请重新确认")
			}
		}
		if e := s.alive(a); e != nil {
			return host.Reply{}, e
		}
		if ctx.Err() != nil {
			return host.Reply{}, ctx.Err()
		}
		s.uploads.PendingVolume(v.Name, true)
		v = host.Request{Op: "unmount", Name: v.Name, Token: out.Text}
	} else if len(streams) > 0 || len(pending) > 0 {
		return host.Reply{}, fmt.Errorf("存储池正在使用，有 %d 个文件请求、%d 项未完成的分块上传。请先在同步状态结束任务或确认强制卸载", len(streams), len(pending))
	}
	if len(s.uploads.PendingVolume(v.Name, false)) > 0 {
		return host.Reply{}, errors.New("仍有分块正在写入，未卸载")
	}
	err = do(v, !offline)
	return out, err
}
