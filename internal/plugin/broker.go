package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

type Item struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Hash     string    `json:"sha256,omitempty"`
	Expected string    `json:"expected,omitempty"`
	Note     string    `json:"note"`
}
type Report struct {
	Epoch      uint64     `json:"epoch"`
	Scan       string     `json:"scan,omitempty"`
	ComparedTo *time.Time `json:"comparedTo,omitempty"`
	Missing    int        `json:"missing,omitempty"`
	Accepted   bool       `json:"accepted,omitempty"`
	ID         string     `json:"id"`
	Generation string     `json:"generation"`
	Time       time.Time  `json:"time"`
	Bytes      int64      `json:"bytes"`
	Count      int        `json:"count"`
	Alerts     int        `json:"alerts"`
	Items      []Item     `json:"items,omitempty"`
}

type Status struct {
	ReportPool string    `json:"reportPool,omitempty"`
	Configured bool      `json:"configured,omitempty"`
	Limited    bool      `json:"limited,omitempty"`
	Subtree    string    `json:"subtree,omitempty"`
	Scanned    int64     `json:"scanned,omitempty"`
	Checked    int64     `json:"checked,omitempty"`
	Files      int       `json:"files,omitempty"`
	Token      string    `json:"token"`
	ID         string    `json:"id"`
	Homes      []string  `json:"homes"`
	Home       string    `json:"home,omitempty"`
	Interval   int       `json:"interval"`
	Last       *Report   `json:"last,omitempty"`
	Status     string    `json:"status"`
	Next       time.Time `json:"next,omitzero"`
	Error      string    `json:"error,omitempty"`
	Blocked    bool      `json:"blocked,omitempty"`
}

type run struct {
	scanned   atomic.Int64
	checked   atomic.Int64
	watch     *vault.TreeWatch
	policy    atomic.Pointer[model.State]
	revoked   atomic.Bool
	until     time.Time
	token     string
	grant     model.ToolScope
	files     []vault.Entry
	nextRead  int
	issued    bool
	serial    sync.Mutex
	finishing bool
	timer     *time.Timer
	cancel    context.CancelFunc
}

// Store only summaries for idle accounts. A full report or integrity
// reference is loaded on demand and never shared with a different user.
type runtimeState struct {
	generation string
	epoch      uint64
	event      string
	last       *Report
	next, due  time.Time
	blocked    bool
	err        string
}
type Broker struct {
	reader     reportReader
	mu         sync.Mutex
	configure  sync.Mutex
	fs         *vault.FS
	store      *model.Store
	host       host.API
	dir        string
	demo       bool
	state      map[string]*runtimeState // account:tool
	active     map[string]*run          // one isolated worker per kind
	lastWorker map[string]time.Time
	uids       map[string]int
	audit      func(user, id, target string, ok bool)
}

func New(dir string, fs *vault.FS, store *model.Store, api host.API, demo bool, uids map[string]int, audit func(string, string, string, bool)) (*Broker, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, os.ErrPermission
	}
	b := &Broker{dir: dir, fs: fs, store: store, host: api, demo: demo, state: make(map[string]*runtimeState), active: make(map[string]*run), lastWorker: make(map[string]time.Time), uids: uids, audit: audit}
	return b, nil
}

func (b *Broker) file(g model.ToolScope) string { return filepath.Join(b.dir, g.User+"."+g.ID+".json") }
func (st *runtimeState) token(g model.ToolScope) string {
	return secure.Digest(fmt.Sprintf("%s/%s/%s/%d/%d/%s", g.Key(), g.Source, g.Generation, g.Epoch, g.Interval, st.event))
}
func validReport(g model.ToolScope, r *Report) bool {
	return r != nil && g.Generation != "" && r.ID == g.ID && r.Generation == g.Generation && r.Epoch == g.Epoch
}
func summary(r Report) *Report { r.Items = nil; return &r }
func schedule(g model.ToolScope, at time.Time) time.Time {
	if g.Interval == 0 {
		return time.Time{}
	}
	return at.Add(time.Duration(g.Interval) * time.Minute)
}
func (b *Broker) slot(g model.ToolScope) *runtimeState {
	st := b.state[g.Key()]
	if st != nil && st.generation == g.Generation && st.epoch == g.Epoch {
		return st
	}
	st = &runtimeState{generation: g.Generation, epoch: g.Epoch, event: secure.Random(12)}
	b.state[g.Key()] = st
	if g.Generation == "" {
		return st
	}
	saved, err := b.readSaved(g)
	if err != nil {
		st.blocked = g.ID == "verify" && !errors.Is(err, errReportPool)
		st.err = err.Error()
	} else if validReport(g, &saved.Report) {
		st.last = summary(saved.Report)
	}
	if st.last != nil {
		st.next = schedule(g, st.last.Time)
	} else {
		st.next = schedule(g, time.Now())
	}
	return st
}

// An unavailable worker must not leave a manual request shown as
// queued indefinitely. Time spent working for another account is free.
func (b *Broker) expireQueue(g model.ToolScope, st *runtimeState, now time.Time) {
	if st.due.IsZero() || b.active[g.ID] != nil {
		return
	}
	last := b.lastWorker[g.ID]
	if last.Before(st.due) {
		last = st.due
	}
	if now.Sub(last) > 2*time.Minute {
		st.due = time.Time{}
		st.err = "存储工具进程未响应，请检查服务或重新运行"
		st.next = schedule(g, now)
		st.event = secure.Random(12)
	}
}
func (b *Broker) Status(user string) []Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.store.Snapshot()
	if u, ok := s.Users[user]; !ok || u.Disabled {
		return nil
	}
	result := make([]Status, 0, len(IDs))
	// The picker always uses all owned roots. Each tool may opt into a
	// narrower directory, derived from the current snapshot.
	roots := s.ToolRoots(user)
	for _, id := range IDs {
		g := s.Tool(user, id)
		st := b.slot(g)
		if st.err == errReportPool.Error() && !st.blocked && st.due.IsZero() && b.active[id] == nil && b.available(g) {
			delete(b.state, g.Key())
			st = b.slot(g)
		}
		b.expireQueue(g, st, time.Now())
		row := Status{ReportPool: g.Storage.Pool, Token: st.token(g), ID: id, Home: s.Home(user), Homes: roots, Interval: g.Interval, Status: "idle", Error: st.err, Next: st.next, Blocked: st.blocked}
		row.Configured = g.Generation != ""
		row.Limited = g.Subtree != ""
		if row.Limited {
			row.Subtree = g.Source
		}
		if g.Storage.Valid() && !b.available(g) {
			row.Error = errReportPool.Error()
			row.Status = "unavailable"
		} else if g.Source == "" {
			row.Error = "暂无可读取的自有目录，请检查存储池和目录权限"
			if row.Limited {
				row.Error = "原扫描目录已不可用，请重新选择。不会自动扩大扫描范围。"
			}
			row.Status = "unavailable"
		} else {
			if validReport(g, st.last) {
				row.Last = summary(*st.last)
			}
			switch {
			case b.active[id] != nil && b.active[id].grant.Key() == g.Key():
				row.Status = "running"
				if j := b.active[id]; j.grant == g {
					row.Scanned = j.scanned.Load()
					row.Files = len(j.files)
					row.Checked = j.checked.Load()
				}
			case !st.due.IsZero():
				row.Status = "waiting"
			case st.err != "":
				row.Status = "error"
			}
		}
		result = append(result, row)
	}
	return result
}
func (b *Broker) Busy() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.active) > 0
}

func (b *Broker) Report(user, id string) (Report, error) {
	return b.Export(context.Background(), user, id, "")
}
func (b *Broker) Export(ctx context.Context, user, id, scan string) (Report, error) {
	b.reader.mu.Lock()
	defer b.reader.mu.Unlock()
	if ctx.Err() != nil {
		return Report{}, ctx.Err()
	}
	r, e := b.readReport(ctx, b.store.Snapshot(), user, id)
	if e == nil && scan != "" && scan != r.Scan {
		return Report{}, errors.New("扫描报告已更新，请重新打开")
	}
	return r, e
}
func (b *Broker) readReport(ctx context.Context, s *model.State, user, id string) (Report, error) {
	if !model.Plugin(id) || !model.Name(user) {
		return Report{}, os.ErrNotExist
	}
	g := s.Tool(user, id)
	if g.Generation == "" || s.CheckTool(g) != nil {
		return Report{}, os.ErrNotExist
	}
	saved, err := b.readSaved(g)
	if err != nil {
		return Report{}, err
	}
	if !validReport(g, &saved.Report) {
		return Report{}, os.ErrNotExist
	}
	for _, v := range saved.Items {
		if ctx.Err() != nil {
			return Report{}, ctx.Err()
		}
		if !s.Can(g.Principal(), v.Path, model.Browse) {
			return Report{}, os.ErrNotExist
		}
	}
	if b.store.Snapshot().Tool(user, id) != g {
		return Report{}, os.ErrNotExist
	}
	return saved.Report, nil
}

func (b *Broker) start(ctx context.Context, id string) error {
	if b.demo {
		return nil
	}
	_, err := b.host.Do(ctx, host.Request{Op: "plugin", Name: id, Action: "start"})
	return err
}

// Workers are shared only by tool kind. A user operation must never
// restart the systemd unit or disconnect somebody else's active job.
func (b *Broker) Restore(ctx context.Context) {
	s := b.store.Snapshot()
	started := make(map[string]bool)
	for key, plan := range s.Tools {
		user, id, _ := strings.Cut(key, ":")
		g := s.Tool(user, id)
		if plan.Interval == 0 || started[id] || s.CheckTool(g) != nil {
			continue
		}
		if err := b.start(ctx, id); err != nil {
			b.mu.Lock()
			b.slot(g).err = "无法启动存储工具进程"
			b.mu.Unlock()
			if b.audit != nil {
				b.audit(user, id, "启动失败", false)
			}
		} else {
			started[id] = true
		}
	}
}

// Configure creates scheduling state on first use only. A user's scope is
// derived afresh under the policy lock, never accepted as request data.
func (b *Broker) Configure(ctx context.Context, user, id, action, token string, interval int) error {
	return b.configureTask(ctx, user, id, action, token, interval, nil, false)
}

// Changing the scope rotates the plan identity. In particular, no previous
// integrity baseline can ever be compared against an unrelated subtree.
func (b *Broker) SetSubtree(ctx context.Context, user, id, token, dir string, reviewed bool) error {
	return b.configureTask(ctx, user, id, "scope", token, 0, &dir, reviewed)
}

func (b *Broker) configureTask(ctx context.Context, user, id, action, token string, interval int, dir *string, reviewed bool) error {
	if !model.Plugin(id) || !model.Name(user) || !model.ValidInterval(interval) || action != "schedule" && interval != 0 {
		return os.ErrInvalid
	}
	b.configure.Lock()
	defer b.configure.Unlock()
	snap := b.store.Snapshot()
	g := snap.Tool(user, id)
	if u, ok := snap.Users[user]; !ok || u.Disabled {
		return os.ErrPermission
	}
	b.mu.Lock()
	st := b.slot(g)
	if !secure.Same(st.token(g), token) {
		b.mu.Unlock()
		return errors.New("任务状态已更新，请刷新后重试")
	}
	active := b.active[id]
	running := active != nil && active.grant.User == user
	if action == "stop" {
		if running {
			b.release(active)
		}
		st.due = time.Time{}
		st.next = schedule(g, time.Now())
		st.event = secure.Random(12)
		b.mu.Unlock()
		return nil
	}
	if running || !st.due.IsZero() {
		b.mu.Unlock()
		return errors.New("已有任务正在排队或扫描")
	}
	blocked := st.blocked
	b.mu.Unlock()
	switch action {
	case "run", "schedule":
		if action == "run" || interval > 0 {
			if blocked {
				return errReference
			}
			if err := snap.CheckTool(g); err != nil {
				return err
			}
			for _, root := range g.Roots() {
				if v, e := b.fs.Stat("personal:"+user, root); e != nil || !v.Dir {
					return errors.New("扫描目录尚未就绪，请检查存储池挂载状态")
				}
			}
		}
	case "scope":
		if dir == nil || *dir == g.Subtree {
			return errors.New("请选择不同的扫描范围")
		}
		if g.Generation != "" && !reviewed {
			return errors.New("请确认更换范围并清除原报告、计划和基线")
		}
		if *dir != "" {
			if !snap.ScanOwned(user, *dir) {
				return os.ErrPermission
			}
			if v, e := b.fs.Stat("personal:"+user, *dir); e != nil || !v.Dir {
				return errors.New("请选择已挂载存储池内本人的可读目录")
			}
		}
	case "clear":
		if g.Generation == "" {
			return os.ErrNotExist
		}
	default:
		return os.ErrInvalid
	}
	reset := action == "clear" || action == "scope"
	planned := g
	if action == "run" || interval > 0 {
		if err := b.assignStorage(ctx, &planned); err != nil {
			return err
		}
	}
	var obsolete string
	if reset && (!b.fs.ManagedPools() || g.Storage.Valid()) {
		var done func()
		var err error
		obsolete, done, err = b.reportPath(g)
		if err != nil {
			return err
		}
		defer done()
	}
	if g.Generation == "" || reset || action == "schedule" || planned.Storage != g.Storage {
		err := b.store.Update(func(d *model.State) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, ok := d.Users[user]; !ok || d.Tool(user, id) != g || d.Users[user].Disabled {
				return os.ErrPermission
			}
			if reset {
				delete(d.Tools, g.Key())
				if dir != nil && *dir != "" {
					if !d.ScanOwned(user, *dir) {
						return os.ErrPermission
					}
					d.Tools[g.Key()] = model.ToolPlan{Subtree: *dir, Generation: secure.Random(16), Epoch: 1}
				}
				return nil
			}
			if action == "run" || interval > 0 {
				if e := d.CheckTool(g); e != nil {
					return e
				}
			}
			plan := planned.ToolPlan
			if g.Generation == "" {
				plan.Generation = secure.Random(16)
				plan.Epoch = 1
			}
			if action == "schedule" {
				plan.Interval = interval
			}
			d.Tools[g.Key()] = plan
			return nil
		})
		if err != nil {
			return err
		}
	}
	b.mu.Lock()
	if reset {
		delete(b.state, g.Key())
		for _, name := range []string{obsolete, b.anchor(g)} {
			if name == "" {
				continue
			}
			if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				b.mu.Unlock()
				return errors.New("已撤销报告，清理文件失败")
			}
		}
		b.mu.Unlock()
		return nil
	}
	updated := b.store.Snapshot()
	latest := updated.Tool(user, id)
	if latest.Generation == "" || latest.Source != g.Source || g.Generation != "" && (latest.Generation != g.Generation || latest.Epoch != g.Epoch) || (action == "run" || interval > 0) && updated.CheckTool(latest) != nil {
		b.mu.Unlock()
		return errors.New("账户或扫描范围已变化，请刷新")
	}
	g = latest
	st = b.slot(g)
	st.event = secure.Random(12)
	if !st.blocked {
		st.err = ""
	}
	if action == "schedule" {
		st.next = schedule(g, time.Now())
	} else {
		st.due = time.Now()
	}
	b.mu.Unlock()
	if action == "schedule" && interval == 0 {
		return nil
	}
	if err := b.start(ctx, id); err != nil {
		b.mu.Lock()
		if b.active[id] == nil || b.active[id].grant.Key() != g.Key() {
			st.err = "存储工具进程启动失败"
			st.due = time.Time{}
		}
		b.mu.Unlock()
		return err
	}
	return nil
}

// Requires b.mu. The worker can only continue with a fresh per-job token.
func (b *Broker) release(job *run) {
	job.revoked.Store(true)
	job.timer.Stop()
	job.cancel()
	job.watch.Close()
	delete(b.active, job.grant.ID)
	b.lastWorker[job.grant.ID] = time.Now()
}
func (b *Broker) fail(job *run, e error) {
	b.mu.Lock()
	id := job.grant.ID
	if b.active[id] != job {
		b.mu.Unlock()
		return
	}
	b.release(job)
	st := b.slot(job.grant)
	st.event = secure.Random(12)
	st.err = e.Error()
	st.next = schedule(job.grant, time.Now())
	b.mu.Unlock()
	if b.audit != nil {
		b.audit(job.grant.User, id, "执行失败", false)
	}
}

func (b *Broker) Reconcile() {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.store.Snapshot()
	for _, j := range b.active {
		if s.CheckTool(j.grant) == nil {
			continue
		}
		b.release(j)
	}
	for key, st := range b.state {
		user, id, _ := strings.Cut(key, ":")
		g := s.Tool(user, id)
		if g.Generation != st.generation || g.Epoch != st.epoch || s.CheckTool(g) != nil || st.last != nil && !validReport(g, st.last) {
			delete(b.state, key)
		}
	}
}

func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Plugin")
	uid, ok := b.uids[id]
	if !ok || !model.Plugin(id) || uid < 0 || local.UID(r) != uid || r.Method != "POST" {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.URL.Path == "/job" {
		b.assign(w, r, id)
		return
	}
	b.mu.Lock()
	job := b.active[id]
	if job == nil || job.finishing || !job.issued || !secure.Same(job.token, r.Header.Get("X-Job")) || time.Now().After(job.until) || !b.valid(id, job) {
		b.mu.Unlock()
		http.Error(w, "expired", 403)
		return
	}
	b.mu.Unlock()
	job.serial.Lock()
	defer job.serial.Unlock()
	b.mu.Lock()
	if b.active[id] != job || job.finishing || !b.valid(id, job) {
		b.mu.Unlock()
		http.Error(w, "expired", 403)
		return
	}
	switch r.URL.Path {
	case "/read":
		i, e := strconv.Atoi(r.URL.Query().Get("index"))
		if e != nil || id == "index" || i < 0 || i >= len(job.files) || i != job.nextContent() {
			b.mu.Unlock()
			http.Error(w, "denied", 403)
			return
		}
		item := job.files[i]
		b.mu.Unlock()
		f, v, e := b.fs.Read(job.grant.Principal(), item.Path)
		if e != nil {
			b.fail(job, errors.New("文件不可读，请检查权限"))
			http.Error(w, "denied", 403)
			return
		}
		defer f.Close()
		if v.ETag != item.ETag {
			b.fail(job, errors.New("扫描期间文件已变化"))
			http.Error(w, "changed", 409)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(item.Size, 10))
		buf := make([]byte, 128<<10)
		for remain := item.Size; remain > 0; {
			if !b.valid(id, job) || !b.store.Snapshot().Can(job.grant.Principal(), item.Path, model.Browse|model.Read) {
				b.fail(job, errors.New("文件或权限发生变化"))
				return
			}
			n, readErr := f.Read(buf[:min(remain, int64(len(buf)))])
			if n > 0 {
				if nw, err := w.Write(buf[:n]); err != nil || nw != n {
					b.fail(job, errors.New("存储工具进程已断开"))
					return
				}
				remain -= int64(n)
			}
			if n == 0 || readErr != nil && remain != 0 {
				b.fail(job, errors.New("读取不完整，请检查文件状态"))
				return
			}
		}
		job.nextRead = i + 1
		job.checked.Store(int64(job.nextRead))
	case "/finish":
		job.finishing = true
		b.mu.Unlock()
		if e := b.finish(r.Context(), id, job, http.MaxBytesReader(w, r.Body, 5<<20)); e != nil {
			b.fail(job, e)
			http.Error(w, "failed", 409)
			return
		}
		w.WriteHeader(204)
	default:
		b.mu.Unlock()
		http.NotFound(w, r)
	}
}

// Called only under the job's serial lock. Dedup skips empty files.
func (j *run) nextContent() int {
	i := j.nextRead
	if j.grant.ID == "dedup" {
		for i < len(j.files) && j.files[i].Size == 0 {
			i++
		}
	}
	return i
}
func (b *Broker) valid(id string, j *run) bool {
	if j.revoked.Load() || j.watch.Changed() || time.Now().After(j.until) || j.grant.ID != id {
		return false
	}
	s := b.store.Snapshot()
	if s != j.policy.Load() {
		if s.CheckTool(j.grant) != nil {
			return false
		}
		j.policy.Store(s)
	}
	return true
}

// Called with the broker locked. Prefer the oldest queued or scheduled
// request. A hot account cannot starve other accounts polling this worker.
func (b *Broker) take(id string, s *model.State, now time.Time) *run {
	if old := b.active[id]; old != nil {
		if b.valid(id, old) {
			return nil
		}
		b.release(old)
		if old.grant == s.Tool(old.grant.User, id) {
			st := b.slot(old.grant)
			st.err = "源文件或权限已变化，请重新运行"
			st.next = schedule(old.grant, now)
			st.event = secure.Random(12)
		}
	}
	var chosen model.ToolScope
	var earliest time.Time
	for key := range s.Tools {
		user, kind, _ := strings.Cut(key, ":")
		if kind != id {
			continue
		}
		g := s.Tool(user, id)
		st := b.slot(g)
		b.expireQueue(g, st, now)
		at := st.due
		if at.IsZero() {
			at = st.next
		}
		if at.IsZero() || at.After(now) || st.blocked || !earliest.IsZero() && !at.Before(earliest) || s.CheckTool(g) != nil {
			continue
		}
		if !b.available(g) {
			st.err = errReportPool.Error()
			st.due = time.Time{}
			st.next = schedule(g, now)
			st.event = secure.Random(12)
			continue
		}
		chosen, earliest = g, at
	}
	b.lastWorker[id] = now
	if earliest.IsZero() {
		return nil
	}
	st := b.slot(chosen)
	st.due, st.next = time.Time{}, time.Time{}
	st.event = secure.Random(12)
	st.err = ""
	job := &run{grant: chosen, token: secure.Random(24), until: now.Add(30 * time.Minute)}
	job.policy.Store(s)
	job.watch = b.fs.WatchScan(chosen.Source, chosen.Principal())
	b.active[id] = job
	return job
}
func (b *Broker) assign(w http.ResponseWriter, r *http.Request, id string) {
	b.configure.Lock()
	b.mu.Lock()
	job := b.take(id, b.store.Snapshot(), time.Now())
	b.configure.Unlock()
	if job == nil {
		b.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), job.until)
	job.cancel = cancel
	job.timer = time.AfterFunc(time.Until(job.until), func() { b.fail(job, errors.New("扫描超时，请稍后重试")) })
	b.mu.Unlock()
	defer cancel()
	payload := order{Token: job.token}
	var size int64
	var files []vault.Entry
	g := job.grant
	var err error
	left, pathBudget := MaxEntries, maxPathJSON
	for _, root := range g.Roots() {
		err = b.fs.Walk(ctx, g.Principal(), root, MaxEntries, func(item vault.Entry) error {
			if left == 0 {
				return vault.ErrLimit
			}
			left--
			job.scanned.Add(1)
			if !b.valid(id, job) {
				return os.ErrPermission
			}
			if item.Dir {
				return nil
			}
			if id != "index" && (item.Size < 0 || item.Size > maxBytes-size) {
				return errors.New("单次内容扫描最多 64 GiB")
			}
			quoted, _ := json.Marshal(item.Path)
			pathBudget -= len(quoted)
			if pathBudget < 0 {
				return vault.ErrLimit
			}
			size += item.Size
			files = append(files, item)
			return nil
		})
		if err != nil {
			break
		}
	}
	if err != nil {
		if errors.Is(err, vault.ErrLimit) {
			err = errors.New("单次扫描超过 50000 项或文件路径记录超过 12 MiB，已保留原报告")
		} else if !strings.Contains(err.Error(), "64 GiB") {
			err = errors.New("扫描中断，请核对自有目录的挂载状态与权限")
		}
		b.fail(job, err)
		http.Error(w, "failed", 409)
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for _, item := range files {
		payload.Files = append(payload.Files, workItem{item.Path, item.Size, item.Modified})
	}
	b.mu.Lock()
	if b.active[id] != job || !b.valid(id, job) {
		b.mu.Unlock()
		b.fail(job, errors.New("扫描期间目录或权限发生变化"))
		http.Error(w, "revoked", 403)
		return
	}
	job.files = files
	job.issued = true
	b.mu.Unlock()
	if err = json.NewEncoder(w).Encode(payload); err != nil {
		b.fail(job, errors.New("工作进程已断开"))
	}
}

// Derive labels from the verified order and validated digests. Metadata,
// filenames and counts supplied by workers are never accepted as facts.
func (b *Broker) finish(ctx context.Context, id string, j *run, r io.Reader) error {
	var out output
	if err := secure.Decode(r, &out); err != nil || out.Failed || id != "index" && j.nextContent() != len(j.files) || len(out.Notes) != len(j.files) || len(out.Hashes) != len(j.files) {
		return errors.New("文件已改变、权限被撤销或报告不完整")
	}
	g := j.grant
	now := time.Now().UTC()
	report := Report{Epoch: g.Epoch, Scan: secure.Random(16), ID: id, Generation: g.Generation, Time: now, Count: len(j.files)}
	seen := make(map[string]bool)
	for i, v := range j.files {
		if !b.valid(id, j) || !b.store.Snapshot().Can(g.Principal(), v.Path, model.Browse) {
			return os.ErrPermission
		}
		if current, e := b.fs.Stat(g.Principal(), v.Path); e != nil || v.ETag != current.ETag {
			return errors.New("扫描期间文件已变化")
		}
		hash, note := out.Hashes[i], ""
		if id == "index" || id == "dedup" && v.Size == 0 {
			if hash != "" {
				return errors.New("超出权限的摘要")
			}
			note = "已索引"
			if id == "dedup" {
				note = "空文件"
			}
		} else {
			if !secure.Hex(hash, 32) || hash != strings.ToLower(hash) {
				return errors.New("无效的文件摘要")
			}
			if id == "dedup" {
				if seen[hash] {
					note = "重复"
					report.Alerts++
				} else {
					note = "首份"
					seen[hash] = true
				}
			} else {
				note = "已计算"
			}
		}
		if note != out.Notes[i] {
			return errors.New("结果与扫描类型不符")
		}
		report.Bytes += v.Size
		report.Items = append(report.Items, Item{Path: v.Path, Size: v.Size, Modified: v.Modified, Hash: hash, Note: note})
	}
	var ref *baseline
	if id == "verify" {
		stored, err := b.readSaved(g)
		if err != nil {
			return err
		}
		ref, err = b.compare(ctx, j, stored.Base, &report)
		if err != nil {
			return err
		}
	}
	b.mu.Lock()
	if b.active[id] != j || !b.valid(id, j) {
		b.mu.Unlock()
		return os.ErrPermission
	}
	reportFile, done, err := b.reportPath(g)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	defer done()
	if id == "verify" {
		if err := secure.Replace(b.anchor(g), []byte(g.Generation)); err != nil {
			b.mu.Unlock()
			return errReference
		}
	}
	if err := secure.Save(reportFile, savedReport{report, ref}); err != nil {
		b.mu.Unlock()
		return errors.New("扫描报告写入失败")
	}
	st := b.slot(g)
	b.release(j)
	st.last = summary(report)
	st.err = ""
	st.next = schedule(g, now)
	st.event = secure.Random(12)
	b.mu.Unlock()
	if b.audit != nil {
		b.audit(g.User, id, fmt.Sprintf("已扫描 %d 个文件，%d 项需关注", report.Count, report.Alerts), true)
	}
	return nil
}
