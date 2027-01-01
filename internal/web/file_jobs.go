package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

const maxFileJobs = 10

// Tasks survive a window closing or a page reload. They do not survive
// logout, a role/permission change, unmount, or a service restart.
type fileQueue struct {
	mu      sync.Mutex
	root    context.Context
	journal string
	slots   chan struct{}
	rows    []*fileJob
	closing bool
	wg      sync.WaitGroup
}
type fileJob struct {
	owner, user, scope, principal string
	work                          vault.Work
	revision                      uint64
	view                          fileJobView
	data                          vault.Result
	cancel                        context.CancelFunc
}
type fileJobView struct {
	ID       string             `json:"id"`
	Scope    string             `json:"scope"`
	Action   string             `json:"action"`
	State    string             `json:"state"`
	Source   string             `json:"source"`
	To       string             `json:"to,omitempty"`
	Count    int                `json:"count"`
	Format   string             `json:"format,omitempty"`
	Started  time.Time          `json:"started"`
	Finished *time.Time         `json:"finished,omitempty"`
	Error    string             `json:"error,omitempty"`
	Progress vault.WorkProgress `json:"progress"`
	Result   *vault.Result      `json:"result,omitempty"`
	Ref      *vault.FileRef     `json:"ref,omitempty"`
}

func (q *fileQueue) init(ctx context.Context) {
	q.root = ctx
	q.slots = make(chan struct{}, 2)
}
func (q *fileQueue) close() {
	q.mu.Lock()
	q.closing = true
	for _, j := range q.rows {
		if j.cancel != nil {
			j.cancel()
		}
	}
	q.mu.Unlock()
	q.wg.Wait()
}

func (q *fileQueue) compact() {
	users := map[string]int{}
	retained, previews := 0, 0
	q.rows = slices.DeleteFunc(q.rows, func(j *fileJob) bool {
		if j.view.Finished == nil {
			return false
		}
		if time.Since(*j.view.Finished) > 30*time.Minute || retained >= 48 || users[j.owner] >= 16 {
			return true
		}
		if len(j.data.Members) > 0 {
			if previews >= 5 {
				return true
			}
			previews++
		}
		retained++
		users[j.owner]++
		return false
	})
}

func (s *Server) fileJobAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	scope := r.URL.Query().Get("view")
	if scope != "personal" && scope != "admin" {
		return nil, os.ErrPermission
	}
	who, e := filePrincipal(r, a)
	if e != nil {
		return nil, e
	}
	q := &s.fileQueue
	if r.Method == "GET" {
		id := r.URL.Query().Get("id")
		out := []fileJobView{}
		q.mu.Lock()
		q.compact()
		st := s.store.Snapshot()
		for _, j := range q.rows {
			if j.owner != a.ID || j.scope != scope || id != "" && id != j.view.ID {
				continue
			}
			v := j.view
			if j.revision != st.Revision || !st.Can(who, v.Source, model.Browse|model.Read) {
				if id != "" {
					q.mu.Unlock()
					return nil, vault.ErrChanged
				}
				v.Source = "权限或配置已变更"
				v.To = ""
				v.Progress = vault.WorkProgress{}
				v.Error = ""
				if v.Finished != nil {
					v.State = "expired"
				}
			} else if id != "" {
				if v.State == "done" {
					data := j.data
					first := j.work.Items[0]
					v.Result = &data
					v.Ref = &first
					inputs := j.work.Items
					q.mu.Unlock()
					// Do not show a digest or preview next to a replacement file.
					for _, x := range inputs {
						cur, err := s.files.Stat(who, x.Path)
						if err != nil || cur.ETag != x.ETag {
							return nil, vault.ErrChanged
						}
					}
					if st != s.store.Snapshot() {
						return nil, vault.ErrChanged
					}
					return v, nil
				}
				q.mu.Unlock()
				return v, nil
			}
			out = append(out, v)
		}
		q.mu.Unlock()
		if id != "" {
			return nil, os.ErrNotExist
		}
		return out, nil
	}
	var in struct {
		vault.Work
		ID string `json:"id,omitempty"`
	}
	if e = input(w, r, &in); e != nil {
		return nil, e
	}
	if in.Action == "cancel" || in.Action == "forget" {
		q.mu.Lock()
		defer q.mu.Unlock()
		for i, j := range q.rows {
			if j.owner == a.ID && j.scope == scope && j.view.ID == in.ID {
				if in.Action == "forget" {
					if j.cancel != nil {
						return nil, errors.New("请先取消运行中的任务")
					}
					q.rows = slices.Delete(q.rows, i, i+1)
				} else if j.cancel != nil {
					j.cancel()
				}
				return map[string]bool{"ok": true}, nil
			}
		}
		return nil, os.ErrNotExist
	}
	if in.ID != "" {
		return nil, vault.ErrPath
	}
	if e = in.Validate(); e != nil {
		return nil, e
	}
	state := s.store.Snapshot()
	for _, ref := range in.Items {
		if !state.Can(who, ref.Path, model.Browse|model.Read) {
			return nil, os.ErrPermission
		}
	}
	if in.To != "" && !state.Can(who, in.To, model.Create) {
		return nil, os.ErrPermission
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closing {
		return nil, context.Canceled
	}
	q.compact()
	running, mine := 0, 0
	for _, j := range q.rows {
		if j.cancel != nil {
			running++
			if j.principal == who {
				mine++
			}
		}
	}
	if running >= maxFileJobs || mine >= 3 {
		return nil, errSlow
	}
	ctx, stop := context.WithTimeout(q.root, 2*time.Hour)
	ctx, leave, e := s.ioGate.track(ctx, nil, in.Paths()...)
	if e != nil {
		stop()
		return nil, e
	}
	job := &fileJob{owner: a.ID, user: a.User, principal: who, scope: scope, work: in.Work, revision: state.Revision, cancel: stop,
		view: fileJobView{ID: secure.Random(16), Scope: scope, Action: in.Action, State: "queued", Count: len(in.Items), Source: in.Items[0].Path, To: in.To, Format: in.Format, Started: time.Now()}}
	q.rows = append([]*fileJob{job}, q.rows...)
	if err := q.checkpoint(); err != nil {
		q.rows = q.rows[1:]
		leave()
		stop()
		return nil, err
	}
	q.wg.Add(1)
	go s.runFileJob(ctx, job, a, ip(r), leave, stop)
	return job.view, nil
}

func (s *Server) runFileJob(ctx context.Context, j *fileJob, a session, client string, leave, stop func()) {
	q := &s.fileQueue
	defer q.wg.Done()
	defer stop()
	defer leave()
	var data vault.Result
	var err error
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case q.slots <- struct{}{}:
		defer func() { <-q.slots }()
		q.mu.Lock()
		j.view.State = "running"
		q.mu.Unlock()
		valid := func() bool {
			_, alive := s.valid(j.owner, false)
			return alive && s.store.Snapshot().Revision == j.revision
		}
		data, err = s.files.Process(ctx, j.principal, j.work, valid, func(p vault.WorkProgress) {
			q.mu.Lock()
			j.view.Progress = p
			q.mu.Unlock()
		})
	}
	target := j.work.Items[0].Path
	if j.work.To != "" {
		target += " → " + j.work.To
	}
	if err != nil && q.root.Err() != nil {
		s.reportInterrupted(j.marker())
	} else {
		s.audit.result(a.User, client, "文件 · "+j.work.Action, target, err)
	}
	now := time.Now()
	q.mu.Lock()
	j.cancel = nil
	j.view.Finished = &now
	switch {
	case err == nil:
		j.view.State = "done"
		j.view.Progress = data.WorkProgress
		j.data = data
	case errors.Is(ctx.Err(), context.Canceled):
		j.view.State = "cancelled"
	default:
		j.view.State = "failed"
		_, j.view.Error = status(err)
	}
	q.compact()
	saved := q.checkpoint()
	q.mu.Unlock()
	if saved != nil {
		s.warn("文件任务记录写入失败", "请检查系统空间与权限。重启后请核对上次任务的输出。", "events", saved)
	}
}
