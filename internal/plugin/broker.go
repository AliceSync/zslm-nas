package plugin

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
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
	Token     string      `json:"token"`
	ID        string      `json:"id"`
	Installed bool        `json:"installed"`
	Grant     model.Grant `json:"grant"`
	Last      *Report     `json:"last,omitempty"`
	Status    string      `json:"status"`
	Next      time.Time   `json:"next"`
	Error     string      `json:"error,omitempty"`
}

type run struct {
	watch     *vault.TreeWatch
	base      *baseline
	policy    *model.State
	revoked   atomic.Bool
	token     string
	until     time.Time
	grant     model.Grant
	files     []vault.Entry
	nextRead  int
	finishing bool
}
type runtimeState struct {
	base       *baseline
	blocked    bool
	job        *run
	last       *Report
	next, seen time.Time
	err        string
	due        bool
}

type Broker struct {
	mu        sync.Mutex
	configure sync.Mutex
	fs        *vault.FS
	store     *model.Store
	host      host.API
	dir       string
	demo      bool
	state     map[string]*runtimeState
	uids      map[string]int
	audit     func(string, string, bool)
}

func New(dir string, fs *vault.FS, store *model.Store, api host.API, demo bool, uids map[string]int, audit func(string, string, bool)) (*Broker, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	if st, e := os.Lstat(dir); e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return nil, os.ErrPermission
	}
	b := &Broker{dir: dir, fs: fs, store: store, host: api, demo: demo, state: map[string]*runtimeState{}, uids: uids, audit: audit}
	for _, id := range IDs {
		g := store.Snapshot().Plugins[id]
		st := &runtimeState{}
		var saved savedReport
		e := secure.LoadBounded(b.file(id), &saved, 32<<20)
		if id == "verify" && g.Generation != "" {
			ref, err := b.loadBase(g, &saved, e)
			if err != nil {
				st.blocked = true
				st.err = err.Error()
			} else {
				st.base = ref
			}
		}
		if !st.blocked && e == nil && saved.Generation == g.Generation && g.Generation != "" {
			st.last = &saved.Report
			if g.Interval > 0 {
				st.next = saved.Time.Add(time.Duration(g.Interval) * time.Minute)
			}
		} else if e != nil && !errors.Is(e, os.ErrNotExist) && !st.blocked {
			st.err = "无法读取旧报告，请检查状态目录或重新配置"
		}
		st.due = g.Enabled && st.last == nil && !st.blocked

		b.state[id] = st
	}
	return b, nil
}
func (b *Broker) file(id string) string { return filepath.Join(b.dir, id+".json") }

func grantToken(g model.Grant) string {
	return secure.Digest(fmt.Sprintf("%s/%d/%t", g.Generation, g.Epoch, g.Enabled))
}
func validReport(g model.Grant, r *Report) bool {
	return g.Enabled && r != nil && r.Generation == g.Generation && r.Epoch == g.Epoch
}

func (b *Broker) Status() []Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Status{}
	for _, id := range IDs {
		st := b.state[id]
		snapshot := b.store.Snapshot()
		g, ok := snapshot.Plugins[id]
		s := Status{Token: grantToken(g), ID: id, Installed: ok, Grant: g, Status: "disabled", Error: st.err, Next: st.next}
		if ok {
			if err := snapshot.CheckGrant(id, g); err != nil {
				s.Status = "disabled"
				s.Error = err.Error()
				out = append(out, s)
				continue
			}
		}
		if validReport(g, st.last) {
			last := *st.last
			last.Items = nil
			s.Last = &last
		}
		if g.Enabled {
			switch {
			case st.job != nil && time.Now().Before(st.job.until):
				s.Status = "running"
			case st.err != "":
				s.Status = "error"
			case st.due || time.Since(st.seen) > 20*time.Second:
				s.Status = "waiting"
			default:
				s.Status = "idle"
			}
		}
		out = append(out, s)
	}
	return out
}
func (b *Broker) Report(id string) (Report, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.state[id]
	snapshot := b.store.Snapshot()
	g := snapshot.Plugins[id]
	if st == nil || !validReport(g, st.last) || snapshot.CheckGrant(id, g) != nil {
		return Report{}, os.ErrNotExist
	}
	return *st.last, nil
}

func (b *Broker) unit(ctx context.Context, id, action string) error {
	if b.demo {
		return nil
	}
	_, e := b.host.Do(ctx, host.Request{Op: "plugin", Name: id, Action: action})
	return e
}
func (b *Broker) Restore(ctx context.Context) {
	for _, id := range IDs {
		snap := b.store.Snapshot()
		if g := snap.Plugins[id]; g.Enabled && snap.CheckGrant(id, g) == nil {
			if e := b.unit(ctx, id, "start"); e != nil {
				b.fail(id, nil, e)
			}
		}
	}
}

// Configure revokes the previous generation before it talks to systemd.
// A delayed worker cannot publish results after a change in its grants.
func (b *Broker) Configure(ctx context.Context, id, action string, g model.Grant) error {
	return b.ConfigureReviewed(ctx, id, action, g, grantToken(b.store.Snapshot().Plugins[id]))
}
func (b *Broker) ConfigureReviewed(ctx context.Context, id, action string, g model.Grant, token string) error {
	if !model.Plugin(id) {
		return errors.New("该应用不可用")
	}
	b.configure.Lock()
	defer b.configure.Unlock()
	snapshot := b.store.Snapshot()
	prior, exists := snapshot.Plugins[id]
	if token != grantToken(prior) {
		return errors.New("应用权限已更新，请刷新后重试")
	}
	if !exists && action != "save" {
		return errors.New("请先配置应用权限")
	}
	switch action {
	case "run":
		if err := snapshot.CheckGrant(id, prior); err != nil {
			return err
		}
		if !prior.Enabled {
			return errors.New("请先启用应用")
		}
		b.mu.Lock()
		if b.state[id].blocked {
			b.mu.Unlock()
			return errReference
		}
		if job := b.state[id].job; job != nil && time.Now().Before(job.until) {
			b.mu.Unlock()
			return errors.New("已有任务正在运行")
		}
		b.state[id].due = true
		b.state[id].err = ""
		b.mu.Unlock()
		return b.unit(ctx, id, "start")
	case "save":
		g.Generation = secure.Random(16)
		g.Epoch = 1
		g.Exclude = slices.Clone(g.Exclude)
	case "start", "stop", "remove":
		g = prior
		g.Enabled = action == "start"
	default:
		return errors.New("无效操作")
	}
	var paths []string
	if action == "save" || action == "start" {
		if err := snapshot.CheckGrant(id, g); err != nil {
			return err
		}
		paths = append(paths, g.Source)
		if action == "save" {
			for _, dir := range g.Exclude {
				if !snapshot.Can("personal:"+g.User, dir, model.Browse) {
					return errors.New("请选择授权用户可见的排除目录")
				}
				paths = append(paths, dir)
			}
		}
		if g.Output != "" {
			paths = append(paths, g.Output)
		}
	}
	e := b.fs.Policy(paths, true, func(s *model.State) error {
		if token != grantToken(s.Plugins[id]) {
			return errors.New("授权用户或目录权限已改变，请刷新")
		}
		if action == "start" || action == "save" {
			if err := s.CheckGrant(id, g); err != nil {
				return err
			}
		}
		if action == "remove" {
			delete(s.Plugins, id)
		} else {
			s.Plugins[id] = g
		}
		return nil
	})
	if e != nil {
		return e
	}
	b.mu.Lock()
	if j := b.state[id].job; j != nil {
		j.revoked.Store(true)
		j.watch.Close()
	}
	st := &runtimeState{due: g.Enabled}
	if action == "start" || action == "stop" {
		st.last = b.state[id].last
		st.base = b.state[id].base
		st.blocked = b.state[id].blocked
		if st.blocked {
			st.err = errReference.Error()
			st.due = false
		}
	}
	b.state[id] = st
	b.mu.Unlock()
	if action == "remove" || action == "save" {
		if e = os.Remove(b.file(id)); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	op := "stop"
	if g.Enabled {
		op = "restart"
	}
	if e = b.unit(ctx, id, op); e != nil {
		b.fail(id, nil, e)
	}
	return e
}

func (b *Broker) fail(id string, job *run, e error) {
	b.mu.Lock()
	s := b.state[id]
	if s.job != job {
		b.mu.Unlock()
		return
	}
	s.err = e.Error()
	if job != nil {
		job.revoked.Store(true)
		job.watch.Close()
	}
	s.job = nil
	s.due = false
	if g := b.store.Snapshot().Plugins[id]; g.Interval > 0 {
		s.next = time.Now().Add(time.Duration(g.Interval) * time.Minute)
	}
	b.mu.Unlock()
	if b.audit != nil {
		b.audit(id, "执行失败", false)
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
	job := b.state[id].job
	if job == nil || job.finishing || !secure.Same(job.token, r.Header.Get("X-Job")) || time.Now().After(job.until) || !b.valid(id, job) {
		b.mu.Unlock()
		http.Error(w, "expired", 403)
		return
	}
	switch r.URL.Path {
	case "/read":
		i, e := strconv.Atoi(r.URL.Query().Get("index"))
		if e != nil || id == "index" || i < job.nextRead || i < 0 || i >= len(job.files) {
			b.mu.Unlock()
			http.Error(w, "denied", 403)
			return
		}
		item := job.files[i]
		job.nextRead = i + 1
		b.mu.Unlock()
		f, v, e := b.fs.Read("plugin:"+id, item.Path)
		if e != nil {
			http.Error(w, "denied", 403)
			return
		}
		defer f.Close()
		if v.ETag != item.ETag {
			http.Error(w, "changed", 409)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(item.Size, 10))
		buf := make([]byte, 256<<10)
		for {
			if !b.valid(id, job) || !b.store.Snapshot().Can("plugin:"+id, item.Path, model.Browse|model.Read) {
				return
			}
			n, err := f.Read(buf)
			if n > 0 {
				if _, e = w.Write(buf[:n]); e != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	case "/finish":
		job.finishing = true
		b.mu.Unlock()
		if e := b.finish(r.Context(), id, job, http.MaxBytesReader(w, r.Body, 1<<20)); e != nil {
			b.fail(id, job, e)
			http.Error(w, "failed", 409)
			return
		}
		w.WriteHeader(204)
	default:
		b.mu.Unlock()
		http.NotFound(w, r)
	}
}
func (b *Broker) valid(id string, j *run) bool {
	snapshot := b.store.Snapshot()
	g := snapshot.Plugins[id]
	return !j.revoked.Load() && !j.watch.Changed() && g.Enabled &&
		g.Generation == j.grant.Generation && g.Epoch == j.grant.Epoch && time.Now().Before(j.until) &&
		(j.policy == snapshot || snapshot.CheckGrant(id, g) == nil)
}

func (b *Broker) assign(w http.ResponseWriter, r *http.Request, id string) {
	b.mu.Lock()
	st := b.state[id]
	snapshot := b.store.Snapshot()
	g := snapshot.Plugins[id]
	now := time.Now()
	st.seen = now
	if st.job != nil && !b.valid(id, st.job) {
		st.job.revoked.Store(true)
		st.job.watch.Close()
		st.job = nil
		st.err = "执行超时、源文件或权限已更改，请重新运行"
		if g.Interval > 0 {
			st.next = now.Add(time.Duration(g.Interval) * time.Minute)
		}
	}
	if !g.Enabled || snapshot.CheckGrant(id, g) != nil || st.blocked || st.job != nil || !st.due && (st.next.IsZero() || now.Before(st.next)) {
		b.mu.Unlock()
		w.WriteHeader(204)
		return
	}
	job := &run{watch: b.fs.Watch(g.Source), base: st.base, policy: snapshot, token: secure.Random(24), grant: g, until: now.Add(30 * time.Minute)}
	st.job = job
	st.due = false
	st.err = ""
	b.mu.Unlock()
	payload := order{Token: job.token}
	var bytes int64
	var files []vault.Entry
	e := b.fs.Walk(r.Context(), "plugin:"+id, g.Source, MaxEntries, func(item vault.Entry) error {
		if item.Dir {
			return nil
		}
		if id != "index" && item.Rights&model.Read == 0 {
			return nil
		}
		bytes += item.Size
		if id != "index" && bytes > maxBytes {
			return errors.New("单次内容扫描最多 64 GiB，请缩小授权目录")
		}
		files = append(files, item)
		return nil
	})
	if e != nil {
		b.fail(id, job, e)
		http.Error(w, "failed", 409)
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for _, item := range files {
		payload.Files = append(payload.Files, workItem{item.Path, item.Size, item.Modified})
	}
	b.mu.Lock()
	if b.state[id].job != job || !b.valid(id, job) {
		b.mu.Unlock()
		http.Error(w, "revoked", 403)
		return
	}
	job.files = files
	b.mu.Unlock()
	if e = json.NewEncoder(w).Encode(payload); e != nil {
		b.fail(id, job, e)
	}
}

func (b *Broker) finish(ctx context.Context, id string, j *run, r io.Reader) error {
	var data output
	if e := secure.Decode(r, &data); e != nil || data.Failed || len(data.Notes) != len(j.files) || len(data.Hashes) != len(j.files) {
		return errors.New("输入文件已改变、权限被撤销或报告不完整")
	}
	now := time.Now().UTC()
	report := Report{Epoch: j.grant.Epoch, Scan: secure.Random(16), ID: id, Generation: j.grant.Generation, Time: now, Count: len(j.files)}
	for i, v := range j.files {
		if !b.store.Snapshot().Can("plugin:"+id, v.Path, model.SourceRights(id)) {
			return os.ErrPermission
		}
		hash, note := data.Hashes[i], data.Notes[i]
		if len(note) > 32 {
			return errors.New("无效的报告")
		}
		if id != "index" && !(id == "dedup" && v.Size == 0) {
			raw, e := hex.DecodeString(hash)
			if e != nil || len(raw) != 32 {
				return errors.New("无效的文件摘要")
			}
		} else if hash != "" {
			return errors.New("超出权限的摘要")
		}
		report.Bytes += v.Size
		if id == "dedup" && note == "重复" {
			report.Alerts++
		}
		report.Items = append(report.Items, Item{Path: v.Path, Size: v.Size, Modified: v.Modified, Hash: hash, Note: note})
	}
	if !b.valid(id, j) || b.store.Snapshot().CheckGrant(id, j.grant) != nil {
		return os.ErrPermission
	}
	var ref *baseline
	if id == "verify" {
		var err error
		ref, err = b.compare(ctx, j, &report)
		if err != nil {
			return err
		}
	}
	if dir := j.grant.Output; dir != "" {
		raw, e := json.MarshalIndent(report, "", "  ")
		if e != nil {
			return e
		}
		dst := path.Join(dir, fmt.Sprintf("%s-%s-%s.json", id, now.Format("20060102-150405"), secure.Random(3)))
		if _, e = b.fs.Put(ctx, "plugin:"+id, dst, bytes.NewReader(raw), vault.WriteOptions{Limit: 64 << 20, Authorize: func() bool { return b.valid(id, j) }}); e != nil {
			return e
		}
	}
	b.mu.Lock()
	s := b.state[id]
	if s.job != j || !b.valid(id, j) {
		b.mu.Unlock()
		return os.ErrPermission
	}
	if id == "verify" && j.base == nil {
		if e := secure.Replace(b.anchor(), []byte(j.grant.Generation)); e != nil {
			b.mu.Unlock()
			return e
		}
	}
	if e := secure.Save(b.file(id), savedReport{report, ref}); e != nil {
		b.mu.Unlock()
		return e
	}
	s.job = nil
	j.watch.Close()
	s.base = ref
	s.last = &report
	s.err = ""
	if j.grant.Interval > 0 {
		s.next = now.Add(time.Duration(j.grant.Interval) * time.Minute)
	}
	b.mu.Unlock()
	if b.audit != nil {
		b.audit(id, fmt.Sprintf("已扫描 %d 个文件", report.Count), true)
	}
	return nil
}

// Reconcile closes any revoked task immediately after the policy transaction.
// The immutable grant was already invalidated before the systemd call, so a
// delayed or lost unit response never extends access to the vault.
func (b *Broker) Reconcile(ctx context.Context, prev *model.State) {
	b.configure.Lock()
	defer b.configure.Unlock()
	current := b.store.Snapshot()
	for _, id := range IDs {
		before, after := prev.Plugins[id], current.Plugins[id]
		if before.Generation != after.Generation || before.Epoch == after.Epoch {
			continue
		}
		b.mu.Lock()
		st := b.state[id]
		if j := st.job; j != nil && j.grant.Epoch != after.Epoch {
			j.revoked.Store(true)
			j.watch.Close()
			st.job = nil
			st.err = "授权范围已更改，原任务已停止"
		}
		if !after.Enabled {
			st.due = false
			st.next = time.Time{}
		}
		b.mu.Unlock()
		if before.Enabled && !after.Enabled {
			if err := b.unit(ctx, id, "stop"); err != nil {
				b.fail(id, nil, err)
			}
		}
	}
}
