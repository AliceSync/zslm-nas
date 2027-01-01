package plugin

import (
	"context"
	"encoding/json"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type lab struct {
	t     *testing.T
	b     *Broker
	c     *http.Client
	fs    *vault.FS
	store *model.Store
}

func fixture(t *testing.T) *lab {
	t.Helper()
	dir := t.TempDir()
	store, err := model.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	err = store.Update(func(s *model.State) error {
		pw := secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}
		s.HomePool = "main"
		s.PoolUsers = map[string][]string{"main": {"alice", "bob"}}
		s.Users["alice"] = model.Account{Role: "admin", Revision: 1, Password: pw}
		s.Users["bob"] = model.Account{Role: "member", Revision: 1, Password: pw, Groups: []string{"team"}}
		s.Groups = []string{"team"}
		s.Rules = []model.Rule{
			{Subject: "user:alice", Path: "/main/user/alice/blocked", Deny: model.Read},
			{Subject: "group:team", Path: "/main/user/bob/private", Deny: model.Browse},
			{Subject: "user:bob", Path: "/main/user/alice", Allow: model.All},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fs := vault.New(dir, store)
	for _, p := range []string{"main/data/user/alice", "main/data/user/bob/private", "main/data/public", "other/data"} {
		if e := os.MkdirAll(filepath.Join(dir, p), 0700); e != nil {
			t.Fatal(e)
		}
	}
	uid := os.Getuid()
	b, err := New(filepath.Join(dir, "reports"), fs, store, nil, true, map[string]int{"index": uid, "dedup": uid, "verify": uid}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "broker.sock")
	server, listener, err := local.Listen(sock, -1, 0600, b)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	c := local.Client(sock)
	t.Cleanup(c.CloseIdleConnections)
	l := &lab{t, b, c, fs, store}
	for _, p := range []string{"main/user/alice/a", "main/user/alice/b", "main/user/alice/blocked", "main/user/bob/bobfile", "main/user/bob/private/secret", "main/public/all", "other/private"} {
		l.write("/"+p, "identical")
	}
	return l
}
func (l *lab) write(p, s string) {
	l.t.Helper()
	v, _ := l.fs.Stat("alice", p)
	if _, err := l.fs.Put(context.Background(), "alice", p, strings.NewReader(s), vault.WriteOptions{ETag: v.ETag}); err != nil {
		l.t.Fatal(p, err)
	}
}
func (l *lab) status(user, id string) Status {
	l.t.Helper()
	for _, st := range l.b.Status(user) {
		if st.ID == id {
			return st
		}
	}
	l.t.Fatal("missing tool", id)
	return Status{}
}
func (l *lab) change(user, id, action string, interval int) {
	l.t.Helper()
	err := l.b.Configure(context.Background(), user, id, action, l.status(user, id).Token, interval)
	if err != nil {
		l.t.Fatal(action, user, id, err)
	}
}
func (l *lab) once(id string) {
	l.t.Helper()
	if err := (worker{id, l.c}).once(context.Background()); err != nil {
		l.t.Fatal(id, err)
	}
}
func (l *lab) report(user, id string) Report {
	l.t.Helper()
	report, err := l.b.Report(user, id)
	if err != nil {
		l.t.Fatal(id, err)
	}
	return report
}
func (l *lab) take(id string) order {
	l.t.Helper()
	res, err := (worker{id, l.c}).send(context.Background(), "job", "", nil)
	if err != nil {
		l.t.Fatal(err)
	}
	defer res.Body.Close()
	var job order
	if err = json.NewDecoder(res.Body).Decode(&job); err != nil {
		l.t.Fatal(err)
	}
	return job
}

func TestWorkerIsolation(t *testing.T) {
	l := fixture(t)
	for _, id := range IDs {
		if l.status("alice", id).Status != "idle" || l.status("bob", id).Last != nil {
			t.Fatal("unexpected initial state")
		}
		l.change("alice", id, "run", 0)
		l.change("bob", id, "run", 0)
		l.once(id)
		rep := l.report("alice", id)
		if rep.Count != 2 || rep.Bytes != 18 || rep.Items[0].Path != "/main/user/alice/a" || rep.Items[1].Path != "/main/user/alice/b" {
			t.Fatal("hidden or foreign content", rep)
		}
		if id == "index" && rep.Items[0].Hash != "" || id == "dedup" && rep.Alerts != 1 || id == "verify" && rep.Alerts != 0 {
			t.Fatal(rep)
		}
		if _, err := l.b.Report("bob", id); err == nil {
			t.Fatal("read another account's results")
		}
		l.once(id)
		bob := l.report("bob", id)
		if bob.Count != 1 || bob.Items[0].Path != "/main/user/bob/bobfile" || bob.Scan == rep.Scan {
			t.Fatal("wrong scope", bob)
		}
		if l.status("alice", id).Last.Items != nil {
			t.Fatal("cached full report")
		}
		if l.status("alice", id).Last.Scan != rep.Scan {
			t.Fatal("replaced another account's report")
		}
	}
	for _, id := range []string{"x", "../alice", "alice:verify"} {
		if _, err := l.b.Report("bob", id); err == nil {
			t.Fatal(id)
		}
		if err := l.b.Configure(context.Background(), "alice", id, "run", "", 0); err == nil {
			t.Fatal(id)
		}
	}
}

func TestWorkerOrderAndStopBoundaries(t *testing.T) {
	l := fixture(t)
	ctx := context.Background()
	l.change("alice", "index", "run", 0)
	job := l.take("index")
	idx := worker{"index", l.c}
	if _, e := idx.hash(ctx, job, 0); e == nil {
		t.Fatal("index read content")
	}
	l.change("alice", "index", "stop", 0)
	l.change("alice", "verify", "run", 0)
	l.change("bob", "verify", "run", 0)
	job = l.take("verify")
	if !l.b.Busy() || l.status("bob", "verify").Status != "waiting" {
		t.Fatal("overlapping queue")
	}
	l.change("bob", "verify", "stop", 0)
	if !l.b.Busy() {
		t.Fatal("cancelled another account")
	}
	w := worker{"verify", l.c}
	if _, e := (worker{"dedup", l.c}).hash(ctx, job, 0); e == nil {
		t.Fatal("worker accepted a foreign token")
	}
	l.write("/main/user/alice/blocked", "hidden change")
	if _, err := w.hash(ctx, job, 0); err != nil {
		t.Fatal("hidden write cancelled scan", err)
	}
	if _, err := w.hash(ctx, job, 0); err == nil {
		t.Fatal("replayed read")
	}
	if _, err := w.send(ctx, "read?index=42", job.Token, nil); err == nil {
		t.Fatal("invalid index")
	}
	l.change("bob", "verify", "run", 0)
	l.change("alice", "verify", "stop", 0)
	if _, err := w.hash(ctx, job, 1); err == nil {
		t.Fatal("stale token")
	}
	l.once("verify")
	if l.report("bob", "verify").Count != 1 {
		t.Fatal("cancelled waiting account")
	}
	if _, err := l.b.Report("alice", "verify"); err == nil {
		t.Fatal("published cancelled run")
	}
}

func TestPerUserReferenceAndRecovery(t *testing.T) {
	l := fixture(t)
	scan := func() Report {
		l.change("alice", "verify", "run", 0)
		l.once("verify")
		return l.report("alice", "verify")
	}
	first := scan()
	if first.ComparedTo == nil || !first.ComparedTo.Equal(first.Time) || first.Alerts != 0 || first.Accepted {
		t.Fatal(first)
	}
	l.write("/main/user/alice/b", "replacement")
	l.write("/main/user/alice/new", "")
	basePath := filepath.Join(filepath.Dir(l.b.dir), "main/data/user/alice/a")
	if err := os.Remove(basePath); err != nil {
		t.Fatal(err)
	}
	second := scan()
	if second.Alerts != 3 || second.Missing != 1 || second.Count != 2 || len(second.Items) != 3 ||
		second.Items[0].Expected != first.Items[1].Hash || second.Items[0].Note != "已变化" ||
		second.Items[1].Note != "已新增" || second.Items[2].Note != "已缺失" || second.Items[2].Expected != first.Items[0].Hash {
		t.Fatal(second)
	}
	// Reload summaries exactly as on startup.
	b, err := New(l.b.dir, l.fs, l.store, nil, true, l.b.uids, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.Restore(context.Background())
	if _, err = b.Report("bob", "verify"); err == nil {
		t.Fatal("foreign summary restored")
	}
	if st := b.Status("alice")[2]; st.Last == nil || st.Last.Scan != second.Scan || st.Last.Items != nil {
		t.Fatal(st)
	}
	if err = b.Accept("bob", second.Scan); err == nil {
		t.Fatal("foreign review")
	}
	third := scan()
	if !third.ComparedTo.Equal(first.Time) || third.Alerts != 3 || third.Scan == second.Scan {
		t.Fatal("lost reference", third)
	}
	if err = b.Accept("alice", second.Scan); err == nil {
		t.Fatal("persisted stale review")
	}
	if err = l.b.Accept("alice", second.Scan); err == nil {
		t.Fatal("stale review")
	}
	if err = l.b.Accept("alice", third.Scan); err != nil {
		t.Fatal(err)
	}
	if err = l.b.Accept("alice", third.Scan); err == nil {
		t.Fatal("replayed review")
	}
	if !l.report("alice", "verify").Accepted {
		t.Fatal("missing acceptance")
	}
	fourth := scan()
	if fourth.Alerts != 0 || !fourth.ComparedTo.Equal(third.Time) {
		t.Fatal(fourth)
	}
	g := l.store.Snapshot().Tool("alice", "verify")
	if err = os.Remove(l.b.file(g)); err != nil {
		t.Fatal(err)
	}
	lost, err := New(l.b.dir, l.fs, l.store, nil, true, l.b.uids, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := lost.Status("alice")[2]
	if !st.Blocked || st.Last != nil || lost.Configure(context.Background(), "alice", "verify", "run", st.Token, 0) == nil {
		t.Fatal("silent reset", st)
	}
	l.change("alice", "verify", "clear", 0)
	if _, err = os.Lstat(l.b.anchor(g)); !os.IsNotExist(err) {
		t.Fatal("marker left behind")
	}
	fifth := scan()
	if fifth.Generation == fourth.Generation || fifth.Alerts != 0 || fifth.Items[0].Note != "新基线" {
		t.Fatal(fifth)
	}
	if err = os.WriteFile(l.b.anchor(g), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = l.b.Report("alice", "verify"); err == nil {
		t.Fatal("damaged marker")
	}
}
func TestRevocationAndRegrant(t *testing.T) {
	l := fixture(t)
	ctx := context.Background()
	l.change("bob", "verify", "run", 0)
	l.once("verify")
	baseline := l.report("bob", "verify")
	l.change("bob", "verify", "run", 0)
	j := l.take("verify")
	l.change("bob", "index", "run", 0)
	if err := l.store.Update(func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Subject: "group:team", Path: "/main/user/bob/bobfile", Deny: model.Read})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := (worker{"verify", l.c}).hash(ctx, j, 0); err == nil {
		t.Fatal("read after revocation")
	}
	if _, err := l.b.Report("bob", "verify"); err == nil {
		t.Fatal("stale report disclosed")
	}
	l.b.Reconcile()
	if l.b.Busy() || l.status("bob", "verify").Last != nil || l.status("bob", "index").Status != "idle" {
		t.Fatal("active or queued work not revoked")
	}
	l.change("bob", "verify", "run", 0)
	l.once("verify")
	if r := l.report("bob", "verify"); r.Count != 0 || len(r.Items) > 0 || r.Alerts != 0 {
		t.Fatal("hidden entry disclosed", r)
	}
	if err := l.store.Update(func(s *model.State) error { s.Rules = s.Rules[:len(s.Rules)-1]; return nil }); err != nil {
		t.Fatal(err)
	}
	if l.status("bob", "verify").Last != nil {
		t.Fatal("restored old results")
	}
	l.change("bob", "verify", "run", 0)
	l.once("verify")
	if r := l.report("bob", "verify"); r.Count != 1 || r.ComparedTo == nil || !r.ComparedTo.Equal(baseline.Time) || r.Alerts != 0 {
		t.Fatal("lost reference", r)
	}
}

func TestScheduleStopStaleAndFailure(t *testing.T) {
	l := fixture(t)
	ctx := context.Background()
	initial := l.status("alice", "index").Token
	for _, iv := range []int{-1, 1, 4, 10081} {
		if l.b.Configure(ctx, "alice", "index", "schedule", initial, iv) == nil {
			t.Fatal(iv)
		}
	}
	l.change("alice", "index", "schedule", 5)
	if l.b.Configure(ctx, "alice", "index", "clear", initial, 0) == nil {
		t.Fatal("stale action")
	}
	st := l.status("alice", "index")
	if st.Interval != 5 || time.Until(st.Next) < 4*time.Minute {
		t.Fatal(st)
	}
	l.b.mu.Lock()
	l.b.state["alice:index"].next = time.Now().Add(-time.Second)
	l.b.mu.Unlock()
	l.once("index")
	original := l.report("alice", "index")
	l.change("alice", "index", "schedule", 0)
	if !l.status("alice", "index").Next.IsZero() {
		t.Fatal("schedule still active")
	}
	l.change("alice", "index", "run", 0)
	job := l.take("index")
	bad := strings.NewReader(`{"notes":["已索引","已索引"],"hashes":["bad",""]}`)
	if _, err := (worker{"index", l.c}).send(ctx, "finish", job.Token, bad); err == nil {
		t.Fatal("accepted bad worker result")
	}
	if l.b.Busy() || l.status("alice", "index").Error == "" || l.report("alice", "index").Scan != original.Scan {
		t.Fatal("lost previous scan on failure")
	}
	l.change("alice", "verify", "run", 0)
	job = l.take("verify")
	l.write("/main/user/alice/a", "edited")
	if _, e := (worker{"verify", l.c}).hash(ctx, job, 0); e == nil {
		t.Fatal("outdated read")
	}
	l.once("verify")
	if l.b.Busy() || l.status("alice", "verify").Error == "" {
		t.Fatal("modified input did not abort")
	}
}

func TestQueueExpiryAndUnreadResults(t *testing.T) {
	l := fixture(t)
	l.change("alice", "index", "run", 0)
	l.b.mu.Lock()
	l.b.state["alice:index"].due = time.Now().Add(-5 * time.Minute)
	l.b.mu.Unlock()
	if st := l.status("alice", "index"); st.Status != "error" || st.Error == "" {
		t.Fatal(st)
	}
	l.change("alice", "index", "run", 0)
	l.once("index")
	l.change("alice", "verify", "run", 0)
	j := l.take("verify")
	w := worker{"verify", l.c}
	if _, e := w.hash(context.Background(), j, 1); e == nil {
		t.Fatal("skipped a file")
	}
	data, _ := json.Marshal(output{Notes: []string{"已计算", "已计算"}, Hashes: []string{strings.Repeat("0", 64), strings.Repeat("1", 64)}})
	if _, e := w.send(context.Background(), "finish", j.Token, strings.NewReader(string(data))); e == nil {
		t.Fatal("report without reads")
	}
	if l.status("alice", "verify").Last != nil {
		t.Fatal("created a false baseline")
	}
	l.write("/main/user/alice/0", "")
	l.write("/main/user/alice/c", "")
	l.change("alice", "dedup", "run", 0)
	l.once("dedup")
	if rep := l.report("alice", "dedup"); rep.Alerts != 1 || rep.Count != 4 || rep.Items[0].Note != "空文件" {
		t.Fatal(rep)
	}
}

func TestRejectSharedReportDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir, nil, nil, nil, true, nil, nil); err == nil {
		t.Fatal("group-accessible report directory")
	}
}
