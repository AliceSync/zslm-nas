package transfer

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

const MaxSize = 64 << 30
const Sample = "作死Nas · 离线下载校验样本\n本文件由本地服务生成，没有发出网络请求。\n"
const SampleURL = "demo://local/sample.txt"

type Task struct {
	ID          string     `json:"id"`
	User        string     `json:"user"`
	Source      string     `json:"source"`
	Path        string     `json:"path"`
	Hash        string     `json:"sha256"`
	Status      string     `json:"status"`
	Threads     int        `json:"threads,omitempty"`
	Connections int        `json:"connections,omitempty"`
	Proxied     bool       `json:"proxied,omitempty"`
	Error       string     `json:"error,omitempty"`
	Bytes       int64      `json:"bytes"`
	Total       int64      `json:"total"`
	Created     time.Time  `json:"created"`
	Finished    *time.Time `json:"finished,omitempty"`
	cancel      context.CancelFunc
}
type Queue struct {
	mu     sync.Mutex
	wg     sync.WaitGroup
	list   []*Task
	slots  chan struct{}
	fs     *vault.FS
	file   string
	demo   bool
	closed bool
	client *http.Client
	audit  func(Task)
}

func New(file string, fs *vault.FS, demo bool, audit func(Task)) (*Queue, error) {
	q := &Queue{fs: fs, file: file, demo: demo, slots: make(chan struct{}, 2), client: client(), audit: audit}
	if e := secure.Load(file, &q.list); e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	for _, t := range q.list {
		if t == nil {
			return nil, errors.New("下载队列文件损坏")
		}
		if t.Status == "waiting" || t.Status == "running" {
			t.Status = "failed"
			t.Error = "服务重启，需重新提交地址"
		}
	}
	return q, nil
}
func (q *Queue) Close() {
	q.mu.Lock()
	q.closed = true
	for _, t := range q.list {
		if t.cancel != nil {
			t.cancel()
		}
	}
	q.mu.Unlock()
	q.wg.Wait()
	q.client.CloseIdleConnections()
}
func (q *Queue) List(who string, admin bool) []Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := []Task{}
	for _, t := range q.list {
		if admin || who == t.User {
			out = append(out, *t)
		}
	}
	return out
}

var sha = regexp.MustCompile("^[0-9a-fA-F]{64}$")

func (q *Queue) AddWith(who, raw, p, digest string, threads int, proxy string, permitted func() bool) (string, error) {
	return q.AddManaged(who, raw, p, digest, threads, proxy, netcfg.Profile{}, permitted)
}
func (q *Queue) Busy() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, t := range q.list {
		if t.cancel != nil {
			return true
		}
	}
	return false
}

func (q *Queue) AddManaged(who, raw, p, digest string, threads int, proxy string, profile netcfg.Profile, permitted func() bool) (string, error) {
	if permitted == nil || !permitted() {
		return "", os.ErrPermission
	}
	if threads < 1 || threads > MaxThreads {
		return "", errors.New("下载连接数必须是 1 至 8")
	}
	transport := q.client
	if proxy != "" || profile.Proxy != "" || profile.DNS != "" || len(profile.Hosts) > 0 || profile.Required {
		var err error
		transport, err = managedClient(profile, proxy)
		if err != nil {
			return "", err
		}
	}
	host := "本机样本"
	if q.demo {
		if raw != SampleURL {
			return "", errors.New("演示模式禁止访问外网，可使用离线样本")
		}
	} else {
		u, e := parseURL(raw)
		if e != nil {
			return "", e
		}
		host = u.Hostname()
	}
	if !sha.MatchString(digest) {
		return "", errors.New("请填写受信来源公布的 64 位 SHA-256")
	}
	if !model.Clean(p) || p == "/" {
		return "", vault.ErrPath
	}
	if parent, e := q.fs.Stat(who, path.Dir(p)); e != nil || !parent.Dir || parent.Rights&model.Create == 0 || path.Dir(p) == "/" {
		return "", os.ErrPermission
	}
	if _, e := q.fs.Stat(who, p); !errors.Is(e, os.ErrNotExist) {
		if e == nil {
			return "", os.ErrExist
		}
		return "", e
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !permitted() {
		return "", os.ErrPermission
	}
	if q.closed {
		return "", errors.New("服务正在停止")
	}
	active := 0
	for _, t := range q.list {
		if t.cancel != nil {
			active++
			if t.Path == p {
				return "", errors.New("目标已有下载任务")
			}
		}
	}
	if active >= 16 {
		return "", errors.New("下载队列已满")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Hour)
	t := &Task{ID: secure.Random(12), User: who, Source: host, Path: p, Hash: strings.ToLower(digest), Threads: threads, Proxied: proxy != "", Status: "waiting", Created: time.Now().UTC(), cancel: cancel}
	list := []*Task{t}
	done := 0
	for _, old := range q.list {
		if old.cancel == nil {
			done++
			if done > 200 {
				continue
			}
		}
		list = append(list, old)
	}
	if e := secure.Save(q.file, list); e != nil {
		cancel()
		return "", e
	}
	q.list = list
	q.wg.Add(1)
	go q.start(ctx, t, raw, transport, permitted)
	return t.ID, nil
}

// Revoke interrupts active and waiting transfers after an account change.
// The independently checked publication guard also covers racing submissions.
func (q *Queue) Revoke(who string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, t := range q.list {
		if t.User == who && t.cancel != nil {
			t.cancel()
		}
	}
}
func (q *Queue) Cancel(who, id string, admin bool) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, t := range q.list {
		if t.ID == id && (admin || t.User == who) && t.cancel != nil {
			t.cancel()
			return nil
		}
	}
	return os.ErrNotExist
}
func (q *Queue) start(ctx context.Context, t *Task, raw string, transport *http.Client, permitted func() bool) {
	if t.Proxied {
		defer transport.CloseIdleConnections()
	}
	defer q.wg.Done()
	var err error
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case q.slots <- struct{}{}:
		q.mu.Lock()
		t.Status = "running"
		q.mu.Unlock()
		if !permitted() {
			err = os.ErrPermission
		} else {
			err = q.fetch(ctx, t, raw, transport, permitted)
		}
		<-q.slots
	}
	q.mu.Lock()
	now := time.Now().UTC()
	t.Finished = &now
	switch {
	case err == nil:
		t.Status = "complete"
	case errors.Is(ctx.Err(), context.Canceled):
		t.Status = "cancelled"
	default:
		t.Status = "failed"
		t.Error = err.Error()
	}
	t.cancel()
	t.cancel = nil
	if e := secure.Save(q.file, q.list); e != nil {
		log.Print("保存下载状态失败: ", e)
	}
	result := *t
	q.mu.Unlock()
	if q.audit != nil {
		q.audit(result)
	}
}

func (q *Queue) fetch(ctx context.Context, t *Task, raw string, transport *http.Client, permitted func() bool) error {
	var r io.Reader
	var total int64
	connections := 1
	if q.demo {
		r = strings.NewReader(Sample)
		total = int64(len(Sample))
	} else {
		source, err := openSource(ctx, transport, raw, t.Threads)
		if err != nil {
			return err
		}
		defer source.Close()
		total = source.size
		connections = source.threads
		r = source
	}
	q.mu.Lock()
	t.Connections = connections
	t.Total = total
	q.mu.Unlock()
	_, err := q.fs.Put(ctx, t.User, t.Path, r, vault.WriteOptions{Authorize: permitted, SHA256: t.Hash, Limit: MaxSize, Progress: func(n int64) {
		q.mu.Lock()
		t.Bytes = n
		q.mu.Unlock()
	}})
	if err != nil {
		for _, e := range []error{errProxy, errDNS, errTLS, errURL, errRange, vault.ErrHash, vault.ErrLimit, vault.ErrSpace, os.ErrPermission, os.ErrExist, context.Canceled, context.DeadlineExceeded} {
			if errors.Is(err, e) {
				return e
			}
		}
		return errors.New("下载或落盘失败，临时内容未发布")
	}
	return nil
}
