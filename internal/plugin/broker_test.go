package plugin

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func TestWorkerIsolation(t *testing.T) {
	tmp := t.TempDir()
	store, e := model.Open(filepath.Join(tmp, "database"))
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if e = store.Update(func(s *model.State) error {
		s.Users["alice"] = model.Account{Role: "admin", Revision: 1, Password: secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}}
		s.Rules = []model.Rule{{Subject: "*", Path: "/main/share/hidden", Deny: model.All}, {Subject: "user:alice", Path: "/main", Allow: model.Browse | model.Read | model.Create}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	fs := vault.New(tmp, store)
	for _, p := range []string{"main/data/share", "main/data/reports", "other/data"} {
		if e = os.MkdirAll(filepath.Join(tmp, p), 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{"main/share/a", "main/share/b", "main/share/hidden", "other/private"} {
		if _, e = fs.Put(ctx, "alice", "/"+p, strings.NewReader("identical"), vault.WriteOptions{}); e != nil {
			t.Fatal(e)
		}
	}
	uid := os.Getuid()
	b, e := New(filepath.Join(tmp, "reports"), fs, store, nil, true, map[string]int{"index": uid, "dedup": uid, "verify": uid}, nil)
	if e != nil {
		t.Fatal(e)
	}
	sock := filepath.Join(tmp, "broker.sock")
	server, l, e := local.Listen(sock, -1, 0600, b)
	if e != nil {
		t.Fatal(e)
	}
	go server.Serve(l)
	defer server.Close()
	c := local.Client(sock)
	defer c.CloseIdleConnections()
	for _, id := range IDs {
		grant := model.Grant{User: "alice", Source: "/main/share", Output: "/main/reports", Enabled: true}
		if e = b.Configure(ctx, id, "save", grant); e != nil {
			t.Fatal(e)
		}
		who := "plugin:" + id
		for _, p := range []string{"/main/share/hidden", "/other/private", "/main/shares/other"} {
			if store.Snapshot().Can(who, p, model.Browse) {
				t.Fatal("leaked", p)
			}
		}
		if store.Snapshot().Can(who, "/main/share/a", model.Delete) || store.Snapshot().Can(who, "/main/share", model.Create) {
			t.Fatal("mutation allowed")
		}
		w := worker{id, c}
		if e = w.once(ctx); e != nil {
			t.Fatal(id, e, b.Status())
		}
		rep, e := b.Report(id)
		if e != nil || rep.Count != 2 {
			t.Fatal(id, e, rep)
		}
		if id == "dedup" && rep.Alerts != 1 {
			t.Fatal(rep)
		}
		if id == "index" {
			if rep.Items[0].Hash != "" || store.Snapshot().Can(who, "/main/share/a", model.Read) {
				t.Fatal("metadata worker read file")
			}
			if e = b.Configure(ctx, id, "run", model.Grant{}); e != nil {
				t.Fatal(e)
			}
			r, e := w.send(ctx, "job", "", nil)
			if e != nil {
				t.Fatal(e)
			}
			var o order
			if e = json.NewDecoder(r.Body).Decode(&o); e != nil {
				t.Fatal(e)
			}
			r.Body.Close()
			if _, e = w.send(ctx, "read?index=0", o.Token, nil); e == nil {
				t.Fatal("broker gave bytes to indexer")
			}
			if _, e = (worker{"dedup", c}).send(ctx, "read?index=0", o.Token, nil); e == nil {
				t.Fatal("token reused across services")
			}
			if e = b.Configure(ctx, id, "stop", model.Grant{}); e != nil {
				t.Fatal(e)
			}
			if _, e = w.send(ctx, "finish", o.Token, strings.NewReader("{}")); e == nil {
				t.Fatal("published revoked job")
			}
		}
	}
	entries, e := fs.List("alice", "/main/reports")
	if e != nil || len(entries) != 3 {
		t.Fatal("unexpected reports", e, entries)
	}
	v, _ := fs.Stat("alice", "/main/share/a")
	_, e = fs.Put(ctx, "alice", v.Path, strings.NewReader("changed"), vault.WriteOptions{ETag: v.ETag})
	if e != nil {
		t.Fatal(e)
	}
	if e = b.Configure(ctx, "verify", "run", model.Grant{}); e != nil {
		t.Fatal(e)
	}
	if e = (worker{"verify", c}).once(ctx); e != nil {
		t.Fatal(e)
	}
	rep, e := b.Report("verify")
	if e != nil || rep.Alerts != 1 {
		t.Fatal("change missed", e, rep)
	}
	rescan := func() Report {
		t.Helper()
		if e := b.Configure(ctx, "verify", "run", model.Grant{}); e != nil {
			t.Fatal(e)
		}
		if e := (worker{"verify", c}).once(ctx); e != nil {
			t.Fatal(e)
		}
		r, e := b.Report("verify")
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	_, e = fs.Trash("alice", "/main/share/b")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = fs.Put(ctx, "alice", "/main/share/c", strings.NewReader("new"), vault.WriteOptions{}); e != nil {
		t.Fatal(e)
	}
	r2 := rescan()
	if r2.Count != 2 || r2.Missing != 1 || r2.Alerts != 3 || r2.Items[0].Expected == "" || r2.Items[2].Note != "已缺失" {
		t.Fatalf("missing changes: %+v", r2)
	}
	if e = b.Accept(rep.Scan); e == nil {
		t.Fatal("accepted stale scan")
	}
	if e = fs.Policy(nil, false, func(d *model.State) error {
		d.Rules = append(d.Rules, model.Rule{Subject: "user:alice", Path: "/main/share/b", Deny: model.Read})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if r := rescan(); r.Missing != 0 || r.Alerts != 2 {
		t.Fatal("leaked hidden historical entries", r)
	}
	if e = fs.Policy(nil, false, func(d *model.State) error { d.Rules = d.Rules[:2]; return nil }); e != nil {
		t.Fatal(e)
	}
	r3 := rescan()
	if r3.Missing != 1 || r3.Alerts != 3 {
		t.Fatal(r3)
	}
	if e = b.Accept(r3.Scan); e != nil {
		t.Fatal(e)
	}
	if e = b.Accept(r3.Scan); e == nil {
		t.Fatal("accepted twice")
	}
	if r := rescan(); r.Alerts != 0 || r.ComparedTo == nil || !r.ComparedTo.Equal(r3.Time) {
		t.Fatal("accept failed", r)
	}
	loaded, e := New(b.dir, fs, store, nil, true, b.uids, nil)
	if e != nil || loaded.state["verify"].blocked || loaded.state["verify"].base == nil || len(loaded.state["verify"].base.Files) != 2 {
		t.Fatal("baseline lost on restart", e)
	}
	if e = os.Remove(b.file("verify")); e != nil {
		t.Fatal(e)
	}
	lost, e := New(b.dir, fs, store, nil, true, b.uids, nil)
	if e != nil || !lost.state["verify"].blocked || lost.Configure(ctx, "verify", "run", model.Grant{}) == nil {
		t.Fatal("missing reference trusted", e)
	}
	if e = b.Configure(ctx, "index", "save", model.Grant{User: "alice", Source: "/main/share", Output: "/main/share"}); e == nil {
		t.Fatal("overlapping grants")
	}
	if e = b.Configure(ctx, "malicious", "save", model.Grant{Source: "/main"}); e == nil {
		t.Fatal("arbitrary plugin")
	}
}

func TestRevocationCancelsOutstandingWorker(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	store, err := model.Open(filepath.Join(tmp, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Update(func(s *model.State) error {
		s.Users["alice"] = model.Account{Role: "admin", Revision: 1, Password: secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}}
		s.HomePool = "main"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fs := vault.New(tmp, store)
	const input, out = "/main/alice/doc", "/main/alice/reports"
	for _, dir := range []string{"main/data/alice/doc/skip", "main/data/alice/reports"} {
		if err := os.MkdirAll(filepath.Join(tmp, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a", "skip/o"} {
		if _, err := fs.Put(ctx, "alice", input+"/"+name, strings.NewReader("identical"), vault.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := New(filepath.Join(tmp, "reports"), fs, store, nil, true, map[string]int{"verify": os.Getuid()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(tmp, "worker.sock")
	srv, l, err := local.Listen(sock, -1, 0600, b)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(l)
	defer srv.Close()
	c := local.Client(sock)
	defer c.CloseIdleConnections()
	w := worker{"verify", c}
	g := model.Grant{User: "alice", Source: input, Output: out, Enabled: true, Exclude: []string{input + "/typo"}}
	if b.Configure(ctx, "verify", "save", g) == nil {
		t.Fatal("missing exclusion accepted")
	}
	g.Exclude = []string{input + "/skip"}
	if err = b.Configure(ctx, "verify", "save", g); err != nil {
		t.Fatal(err)
	}
	if err = w.once(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := b.Report("verify")
	if err != nil || rep.Count != 1 || rep.Items[0].Path != input+"/a" {
		t.Fatal(err, rep)
	}
	reviewed := grantToken(store.Snapshot().Plugins["verify"])
	if err = b.ConfigureReviewed(ctx, "verify", "run", model.Grant{}, reviewed); err != nil {
		t.Fatal(err)
	}
	resp, err := w.send(ctx, "job", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var o order
	err = json.NewDecoder(resp.Body).Decode(&o)
	resp.Body.Close()
	if err != nil || len(o.Files) != 1 {
		t.Fatal(err, o)
	}
	before := store.Snapshot()
	for _, block := range []bool{true, false} {
		if err := fs.Policy(nil, false, func(s *model.State) error {
			s.Rules = nil
			if block {
				s.Rules = []model.Rule{{Subject: "user:alice", Path: input + "/a", Deny: model.Read}}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err = b.Report("verify"); err == nil {
			t.Fatal("stale report")
		}
		for _, status := range b.Status() {
			if status.ID == "verify" && status.Last != nil {
				t.Fatal("stale dashboard")
			}
		}
	}
	// Even when the unit stop is delayed and permissions have already
	// returned, the earlier worker must not receive bytes or publish.
	if _, err = w.hash(ctx, o, 0); err == nil {
		t.Fatal("revoked job read")
	}
	raw, _ := json.Marshal(output{Hashes: []string{secure.Digest("identical")}, Notes: []string{""}})
	if _, err = w.send(ctx, "finish", o.Token, strings.NewReader(string(raw))); err == nil {
		t.Fatal("revoked publish")
	}
	if err = b.ConfigureReviewed(ctx, "verify", "save", g, reviewed); err == nil {
		t.Fatal("stale edit")
	}
	b.Reconcile(ctx, before)
	if jobs := b.state["verify"]; jobs.job != nil || jobs.base == nil {
		t.Fatal("job was not dropped or reference lost")
	}
	files, err := fs.List("alice", out)
	if err != nil || len(files) != 1 {
		t.Fatal(err, files)
	}
	if err = b.Configure(ctx, "verify", "run", model.Grant{}); err != nil {
		t.Fatal(err)
	}
	if err = w.once(ctx); err != nil {
		t.Fatal(err)
	}
	if next, err := b.Report("verify"); err != nil || next.ComparedTo == nil || !next.ComparedTo.Equal(rep.Time) || next.Alerts != 0 {
		t.Fatal(err, next)
	}
	before = store.Snapshot()
	if err := fs.Policy(nil, false, func(s *model.State) error {
		s.Rules = []model.Rule{{Subject: "*", Path: out, Deny: model.Create}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b.Reconcile(ctx, before)
	if store.Snapshot().Plugins["verify"].Enabled || b.Configure(ctx, "verify", "start", g) == nil {
		t.Fatal("root revocation ignored")
	}
}
