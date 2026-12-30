//go:build nasprototype

package web

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/market"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Runs are serialized and attempts are recorded before dispatch. A restart
// does not replay a partially completed job. The application receives no
// unselected file contents or output channel, even if its interactive view
// has obtained those extra permissions.
type scheduleStatus struct {
	Generation string    `json:"generation"`
	Last       time.Time `json:"last"`
	Next       time.Time `json:"next"`
	Result     string    `json:"result"`
}
type appSchedules struct {
	mu   sync.Mutex
	wg   sync.WaitGroup
	file string
	runs map[string]scheduleStatus
}

func (j *appSchedules) init(dir string) error {
	j.file = filepath.Join(dir, "app-jobs.json")
	j.runs = make(map[string]scheduleStatus)
	if err := secure.LoadBounded(j.file, &j.runs, 1<<20); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if j.runs == nil || len(j.runs) > 64 {
		return errors.New("应用计划记录损坏")
	}
	for id, r := range j.runs {
		if !gnapp.ID.MatchString(id) || !secure.Hex(r.Generation, 16) || !slices.Contains([]string{"running", "ok", "error"}, r.Result) {
			return errors.New("应用计划状态无效")
		}
		if r.Result == "running" {
			r.Result = "error"
			j.runs[id] = r
		}
	}
	return nil
}
func (j *appSchedules) status(id string, g model.AppGrant) scheduleStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := j.runs[id]
	if v.Generation != g.Generation {
		return scheduleStatus{}
	}
	return v
}
func (j *appSchedules) record(id string, r scheduleStatus, d *model.State) error {
	if j.file == "" {
		return errors.New("应用计划已暂停，请核对运行记录")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	for k, v := range j.runs {
		if d.Apps[k].Generation != v.Generation || d.Apps[k].Every == 0 {
			delete(j.runs, k)
		}
	}
	j.runs[id] = r
	return secure.Save(j.file, j.runs)
}

func (s *labComponent) scheduleLoop(ctx context.Context) {
	defer s.schedules.wg.Done()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.runDue(ctx, now)
		}
	}
}
func (s *labComponent) runDue(ctx context.Context, now time.Time) {
	for id, g := range s.store.Snapshot().Apps {
		if ctx.Err() != nil {
			return
		}
		if g.Every == 0 || now.Before(s.schedules.status(id, g).Next) {
			continue
		}
		if !s.writeGate.TryRLock() {
			continue
		}
		if !s.stopping && s.volumeMu.TryLock() {
			if s.store.Snapshot().Apps[id].Generation == g.Generation && !now.Before(s.schedules.status(id, g).Next) {
				_ = s.runSchedule(ctx, id, g.Digest, now)
			}
			s.volumeMu.Unlock()
		}
		s.writeGate.RUnlock()
	}
}

// The caller holds the market write lock, including for manual test runs.
func (s *labComponent) runSchedule(ctx context.Context, id, digest string, now time.Time) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	d := s.store.Snapshot()
	g, ok := d.Apps[id]
	if !ok || g.Every == 0 || g.Digest != digest || !d.AppAllowed(g.RunAs, id, digest) || d.Users[g.RunAs].Role != "member" || !slices.Contains(g.Users, g.RunAs) {
		return os.ErrPermission
	}
	list, e := s.market(ctx, market.Request{Action: "list"})
	if e != nil {
		return e
	}
	if !slices.ContainsFunc(list.Apps, func(v market.Listing) bool {
		return v.ID == id && v.Enabled && v.Installed != nil && v.Installed.Digest == digest && slices.Contains(v.Installed.Permissions, "background")
	}) {
		return errors.New("定时应用未启用")
	}
	status := scheduleStatus{Generation: g.Generation, Last: now.UTC(), Next: now.Add(time.Duration(g.Every) * time.Minute).UTC(), Result: "running"}
	if e = s.schedules.record(id, status, d); e != nil {
		return e
	}
	defer func() {
		status.Result = "ok"
		if err != nil {
			status.Result = "error"
		}
		if e := s.schedules.record(id, status, s.store.Snapshot()); e != nil && err == nil {
			err = e
		}
		s.audit.record(g.RunAs, "local", "定时应用 · "+id, "", err == nil)
	}()
	req := gnapp.Request{App: id, Action: "tick", User: g.RunAs}
	if g.Source != "" {
		page, e := s.files.Page(ctx, g.RunAs, g.Source, "", 256)
		if e != nil {
			return e
		}
		req.More = page.Next != ""
		for _, v := range page.Items {
			req.Files = append(req.Files, gnapp.Entry{Name: v.Name, Dir: v.Dir, Size: v.Size, Modified: v.Modified.Unix()})
		}
	}
	current := s.store.Snapshot()
	if !current.AppAllowed(g.RunAs, id, digest) || current.Apps[id].Generation != g.Generation || current.Apps[id].RunAs != g.RunAs || current.Users[g.RunAs].Role != "member" || g.Source != "" && !current.Can(g.RunAs, g.Source, model.Browse) {
		return os.ErrPermission
	}
	for _, v := range req.Files {
		if !current.Can(g.RunAs, path.Join(g.Source, v.Name), model.Browse) {
			return os.ErrPermission
		}
	}
	reply, e := s.market(ctx, market.Request{Action: "call", ID: id, Digest: digest, Generation: g.Generation, Private: g.Private, Call: &req})
	if e != nil {
		return e
	}
	if reply.Page == nil || reply.Page.Validate() != nil || len(reply.Page.Export) > 0 || reply.Page.SaveConfig || len(reply.Page.Config) != 0 || reply.Page.Save || len(reply.Page.Data) != 0 {
		return os.ErrPermission
	}
	if reply.Page.Notify && s.store.Snapshot().AppAllowed(g.RunAs, id, digest) {
		s.appNotification(g.RunAs, id)
	}
	return nil
}
