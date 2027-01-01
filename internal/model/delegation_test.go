package model

import (
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func delegationPolicy(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	err = store.Update(func(s *State) error {
		s.HomePool = "pool"
		s.PoolUsers = map[string][]string{"pool": {"alice", "tom"}}
		pw := secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}
		s.Users["alice"] = Account{Role: "admin", Revision: 1, Password: pw}
		s.Users["tom"] = Account{Role: "member", Revision: 1, Password: pw, Groups: []string{"video"}}
		s.Groups = []string{"video"}
		s.Rules = []Rule{
			{Subject: "group:video", Path: "/pool", Allow: Browse | Read},
			{Subject: "user:tom", Path: "/pool/public/protected", Deny: Read},
			{Subject: "*", Path: "/pool/public/hide", Deny: Browse},
			{Subject: "user:tom", Path: "/extra/sub", Allow: All},
		}
		for _, user := range []string{"alice", "tom"} {
			for _, id := range []string{"index", "verify", "dedup"} {
				s.Tools[ToolKey(user, id)] = ToolPlan{Generation: secure.Random(16), Epoch: 1}
			}
		}
		s.Rules = append(s.Rules, Rule{Subject: "group:video", Path: "/pool/user/tom/unreadable", Deny: Read}, Rule{Subject: "user:alice", Path: "/pool/user/alice/hidden", Deny: Browse})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestToolsAreAlwaysRootedInThePersonalView(t *testing.T) {
	s := delegationPolicy(t).Snapshot()
	for _, user := range []string{"tom", "alice"} {
		for _, id := range []string{"index", "dedup", "verify"} {
			g := s.Tool(user, id)
			if err := s.CheckTool(g); err != nil {
				t.Fatal(err)
			}
			scope := g.Principal()
			own := s.Home(user) + "/normal"
			if !s.Can(scope, own, Browse) || s.Can(scope, own, Read) != (id != "index") {
				t.Fatal("wrong read rights", scope)
			}
			for _, right := range []Access{Delete, Create, Write} {
				if s.Can(scope, own, right) {
					t.Fatal(scope, right)
				}
			}
			for _, p := range []string{"/pool", "/pool/public", "/extra/sub", "/pool/user/tom/unreadable/child", "/pool/user/alice/hidden", "/pool/" + user + "2"} {
				if s.Can(scope, p, Browse) {
					t.Fatal("escaped", scope, p)
				}
			}
			g.Source = "/pool/public"
			if s.CheckTool(g) == nil {
				t.Fatal("accepted alternate source")
			}
		}
	}
	if s.Can("tool:alice:unknown", "/pool/user/alice", Browse) || s.Can("plugin:verify", "/pool/user/tom", Browse) {
		t.Fatal("unknown worker")
	}
}
func TestToolsInvalidateOnlyAffectedAccounts(t *testing.T) {
	store := delegationPolicy(t)
	snapshot := store.Snapshot()
	for _, deny := range []bool{true, false} {
		err := store.Update(func(s *State) error {
			if deny {
				s.Rules = append(s.Rules, Rule{Subject: "group:video", Path: "/pool/user/tom/new", Deny: Read})
			} else {
				s.Rules = s.Rules[:len(s.Rules)-1]
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		next := store.Snapshot()
		if next.Tool("tom", "verify").Epoch != snapshot.Tool("tom", "verify").Epoch+1 || next.Tool("alice", "verify") != snapshot.Tool("alice", "verify") {
			t.Fatal("epoch isolation")
		}
		snapshot = next
	}
	if e := store.Update(func(s *State) error {
		s.HomePool = "other"
		s.PoolUsers = map[string][]string{"other": {"alice", "tom"}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if store.Snapshot().Tool("alice", "verify").Generation == snapshot.Tool("alice", "verify").Generation {
		t.Fatal("baseline reused on another pool")
	}
	if e := store.Update(func(s *State) error { s.Tools["tom:unknown"] = s.Tools["tom:index"]; return nil }); e == nil {
		t.Fatal("unknown tool")
	}
}
