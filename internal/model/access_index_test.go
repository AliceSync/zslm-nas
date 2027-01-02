package model

import (
	"fmt"
	"slices"
	"sync"
	"testing"
)

func wideAccessFixture() *State {
	s := &State{Users: map[string]Account{
		"alice": {Role: "admin"}, "bob": {Role: "member", Groups: []string{"media"}}, "carol": {Role: "member", Disabled: true}},
		PoolUsers: map[string][]string{"pool": {"alice", "bob"}, "home": {"alice", "bob"}},
		Folders:   map[string]FolderPolicy{"/pool/共享": {Owner: "bob"}, "/pool/共享/独立": {Isolated: true}, "/pool/共享甲": {Owner: "bob"}},
		Rules: []Rule{
			{Path: "/", Subject: "*", Allow: Browse},
			{Path: "/pool", Subject: "group:media", Allow: All},
			{Path: "/pool/共享", Subject: "group:media", Deny: Delete},
			{Path: "/pool/共享/独立", Subject: "user:bob", Allow: Read | Browse, SelfOnly: true},
			{Path: "/pool/共享/独立/孙", Subject: "user:bob", Allow: All},
			{Path: "/pool/user/bob/私人", Subject: "user:bob", Deny: Read},
			{Path: "/pool/user/bob", Subject: "user:alice", Allow: Read | Browse},
		},
		Tools: map[string]ToolPlan{ToolKey("bob", "index"): {Generation: "1", Epoch: 1}},
	}
	for i := len(s.Rules); i < 4096; i++ {
		s.Rules = append(s.Rules, Rule{Path: fmt.Sprintf("/pool/影集/%04d", i), Subject: "user:bob", Deny: Write})
	}
	return s
}

func TestAccessIndexMatchesPolicy(t *testing.T) {
	s := wideAccessFixture()
	s.indexAccess()
	// A value copy can be edited independently and must never reuse the old map.
	slow := *s
	if slow.indexed() {
		t.Fatal("shallow copy inherited snapshot index")
	}
	for _, u := range []string{"alice", "personal:alice", "bob", "personal:bob", "carol", "missing", "tool:" + ToolKey("bob", "index")} {
		for _, p := range []string{"/", "/pool", "/pool/共享", "/pool/共享甲", "/pool/共享/独立", "/pool/共享/独立/孙", "/pool/共享/独立/孙/file", "/pool/user/bob/私人", "/pool/user/alice", "/pool/system/db", "/pool/影集/4095/data", "/pool/影集/40950", "/pool/../a"} {
			if got, want := s.Rights(u, p), slow.Rights(u, p); got != want {
				t.Fatalf("%s %s got %d want %d", u, p, got, want)
			}
			for _, mode := range []Access{Browse, Read, Write, Delete, All} {
				if s.Can(u, p, mode) != slow.Can(u, p, mode) {
					t.Fatalf("%s %s mode %d", u, p, mode)
				}
			}
		}
		if !slices.Equal(s.Homes(u), slow.Homes(u)) || !slices.Equal(s.ToolRoots(u), slow.ToolRoots(u)) {
			t.Fatal("scope changed", u)
		}
	}
	before := s.Homes("bob")
	before[0] = "/other"
	if slices.Contains(s.Homes("bob"), "/other") {
		t.Fatal("escaped mutable index")
	}
	slow.Rules = []Rule{{Subject: "user:bob", Path: "/", Deny: Browse}}
	if slow.Can("bob", "/pool", Browse) || !s.Can("bob", "/pool", Browse) {
		t.Fatal("preview changed published policy")
	}
}

func BenchmarkDirectoryACL(b *testing.B) {
	for _, indexed := range []bool{false, true} {
		b.Run(fmt.Sprintf("index=%t", indexed), func(b *testing.B) {
			s := wideAccessFixture()
			if indexed {
				s.indexAccess()
			}
			b.ReportAllocs()
			for b.Loop() {
				if !s.Can("personal:bob", "/pool/影集/4095/照片.jpg", Browse|Read) {
					b.Fatal("denied")
				}
			}
		})
	}
}

func TestToolRootIntersections(t *testing.T) {
	roots := []string{"/pool/a-old", "/pool/a/1", "/pool/a/13", "/pool/家庭", "/pool/资料/原版"}
	slices.Sort(roots)
	for _, p := range []string{"/", "/pool", "/pool/a", "/pool/a/1", "/pool/a/1/sub", "/pool/a/12", "/pool/a/13/abc", "/pool/a-older", "/pool/家庭", "/pool/家庭/私有", "/pool/家庭视频", "/pool/资料", "/pool/资料/原", "/other"} {
		want := slices.ContainsFunc(roots, func(v string) bool { return Under(v, p) || Under(p, v) })
		if intersectsToolRoots(roots, p) != want || intersectsToolRoots(nil, p) {
			t.Fatal(p)
		}
	}
}

func TestManyToolRootsPerSnapshot(t *testing.T) {
	store := delegationPolicy(t)
	if err := store.Update(func(s *State) error {
		s.Folders = map[string]FolderPolicy{}
		for i := 0; i < 4096; i++ {
			s.Folders[fmt.Sprintf("/pool/媒体/%04d", i)] = FolderPolicy{Owner: "tom"}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	first := store.Snapshot()
	var group sync.WaitGroup
	for i := range 16 {
		group.Go(func() {
			scope := first.Tool("tom", "index")
			roots := first.ToolRoots("tom")
			if len(roots) != 4097 || first.CheckTool(scope) != nil || len(scope.Roots()) != len(roots) {
				t.Error("incorrect cached scope", i, len(roots))
				return
			}
			roots[0] = "/changed"
		})
	}
	group.Wait()
	before := first.Tool("tom", "index")
	if first.ToolRoots("tom")[0] == "/changed" {
		t.Fatal("returned mutable cached paths")
	}
	if err := store.Update(func(s *State) error {
		s.Rules = append(s.Rules, Rule{Subject: "user:tom", Path: "/pool/媒体/0001", Deny: Read})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	next := store.Snapshot()
	if len(next.ToolRoots("tom")) != 4096 || next.CheckTool(before) == nil || first.CheckTool(before) != nil {
		t.Fatal("stale scope after revocation")
	}
	if err := store.Update(func(s *State) error {
		s.Folders["/pool/媒体/0012"] = FolderPolicy{Owner: "alice"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(store.Snapshot().ToolRoots("tom")) != 4095 || store.Snapshot().CheckTool(next.Tool("tom", "index")) == nil {
		t.Fatal("ownership transfer left stale grant")
	}
}
