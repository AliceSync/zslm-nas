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
		s.Rules = append(s.Rules, model.Rule{Subject: "*", Path: "/main/share/hidden", Deny: model.All})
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
		grant := model.Grant{Source: "/main/share", Output: "/main/reports", Enabled: true}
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
		d.Rules = append(d.Rules, model.Rule{Subject: "plugin:verify", Path: "/main/share/b", Deny: model.Read})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if r := rescan(); r.Missing != 0 || r.Alerts != 2 {
		t.Fatal("leaked hidden historical entries", r)
	}
	if e = fs.Policy(nil, false, func(d *model.State) error { d.Rules = d.Rules[:1]; return nil }); e != nil {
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
	if e = b.Configure(ctx, "index", "save", model.Grant{Source: "/main/share", Output: "/main/share"}); e == nil {
		t.Fatal("overlapping grants")
	}
	if e = b.Configure(ctx, "malicious", "save", model.Grant{Source: "/main"}); e == nil {
		t.Fatal("arbitrary plugin")
	}
}
