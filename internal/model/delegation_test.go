package model

import (
	"fmt"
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
		s.Plugins["dedup"] = Grant{User: "tom", Source: "/pool/public", Output: "/pool/tom/out", Exclude: []string{"/pool/public/tmp"}, Enabled: true, Generation: secure.Random(16)}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestDelegatedScopeAndPrivatePaths(t *testing.T) {
	store := delegationPolicy(t)
	s := store.Snapshot()
	g := s.Plugins["dedup"]
	app := "plugin:dedup"
	if !s.Can("alice", g.Source, All) || s.CheckGrant("dedup", Grant{User: "alice", Source: g.Source}) == nil {
		t.Fatal("delegated admin authority")
	}
	if s.CheckGrant("dedup", Grant{User: "alice", Source: "/pool/alice"}) != nil {
		t.Fatal("admin unable to delegate own home")
	}
	if s.CheckGrant("index", Grant{User: "tom", Source: "/pool/public/protected"}) != nil {
		t.Fatal("metadata should be visible")
	}
	if !s.Pinned("/pool/public/tmp") || s.Pinned("/pool/public/other") {
		t.Fatal("exclusion anchor")
	}
	for _, p := range []string{"/pool/other", "/pool/publicity", "/pool/public/tmp", "/pool/public/tmp/x", "/pool/public/hide/x", "/pool/tom/out/sub/file", "/pool/tom"} {
		if s.Rights(app, p) != 0 || s.Can(app, p, Browse) {
			t.Errorf("leaked %s", p)
		}
	}
	if !s.Can(app, "/pool/public/tmp2/a", Browse|Read) || s.Can(app, "/pool/public/protected/x", Read) || s.Can(app, g.Source, Write) {
		t.Fatal("source ACL/cap")
	}
	for _, p := range []string{g.Output, g.Output + "/x.json"} {
		if !s.Can(app, p, Browse|Create) || s.Rights(app, p)&(Read|Write|Delete) != 0 {
			t.Fatal("output scope", p)
		}
	}
	if s.Can("plugin:unknown", "/pool", 0) || s.Can("plugin:unknown", "/pool", Browse) || s.Can(app, g.Source, 0) {
		t.Fatal("fail closed")
	}
	cases := []Grant{
		{User: "tom", Source: "/pool/alice"}, {User: "tom", Source: "/extra/sub"},
		{User: "tom", Source: "/pool/public/protected"}, {User: "tom", Source: "/pool/public", Output: "/pool/reports"},
		{User: "tom", Source: "/pool/public", Output: "/pool/public/a"}, {User: "tom", Source: "/pool/tom/a", Output: "/pool/tom"},
		{User: "tom", Source: g.Source, Exclude: []string{g.Source}}, {User: "tom", Source: g.Source, Exclude: []string{"/pool/publicity"}},
		{User: "tom", Source: g.Source, Exclude: []string{g.Source + "/a", g.Source + "/a/b"}},
		{User: "tom", Source: g.Source, Exclude: []string{g.Source + "/a/.."}},
		{User: "plugin:verify", Source: g.Source}, {User: "tom", Source: "/"},
	}
	many := g
	for i := 0; i < 32; i++ {
		many.Exclude = append(many.Exclude, fmt.Sprintf("%s/%d", g.Source, i))
	}
	for _, bad := range append(cases, many) {
		if s.CheckGrant("dedup", bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := store.Update(func(d *State) error {
		d.Rules = append(d.Rules, Rule{Subject: app, Path: "/pool", Allow: All})
		return nil
	}); err == nil {
		t.Fatal("manual plugin ACL")
	}
	if err := store.Update(func(d *State) error { x := d.Plugins["dedup"]; x.Exclude = nil; d.Plugins["dedup"] = x; return nil }); err == nil {
		t.Fatal("changed scope within generation")
	}
}

func TestRevocationChangesEpochWithoutImplicitRestart(t *testing.T) {
	store := delegationPolicy(t)
	update := func(edit func(*State)) Grant {
		t.Helper()
		if err := store.Update(func(d *State) error { edit(d); return nil }); err != nil {
			t.Fatal(err)
		}
		return store.Snapshot().Plugins["dedup"]
	}
	g := update(func(d *State) { d.Rules = append(d.Rules, Rule{Subject: "user:alice", Path: "/pool", Allow: Browse}) })
	if g.Epoch != 1 {
		t.Fatal("unrelated user changed grant", g)
	}
	g = update(func(d *State) {
		d.Rules = append(d.Rules, Rule{Subject: "*", Path: g.Source + "/hidden", Deny: Browse})
	})
	if !g.Enabled || g.Epoch != 2 {
		t.Fatal("child denial", g)
	}
	g = update(func(d *State) { d.Rules = d.Rules[:len(d.Rules)-1] })
	if !g.Enabled || g.Epoch != 3 {
		t.Fatal("stale authorization revived", g)
	}
	g = update(func(d *State) { u := d.Users["tom"]; u.Groups = nil; d.Users["tom"] = u })
	if g.Enabled || g.Epoch != 4 {
		t.Fatal("removed membership still active", g)
	}
	if err := store.Update(func(d *State) error {
		current := d.Plugins["dedup"]
		current.Enabled = true
		d.Plugins["dedup"] = current
		return nil
	}); err == nil {
		t.Fatal("unauthorized reactivation")
	}
	g = update(func(d *State) { u := d.Users["tom"]; u.Groups = []string{"video"}; d.Users["tom"] = u })
	if g.Enabled || g.Epoch != 5 {
		t.Fatal("implicit restoration", g)
	}
	g = update(func(d *State) { current := d.Plugins["dedup"]; current.Enabled = true; d.Plugins["dedup"] = current })
	if !g.Enabled {
		t.Fatal("explicit reactivation failed")
	}
	g = update(func(d *State) { d.Rules = append(d.Rules, Rule{Subject: "user:tom", Path: g.Output, Deny: Create}) })
	if g.Enabled || store.Snapshot().Can("plugin:dedup", g.Source, Read) {
		t.Fatal("output revoked")
	}
}
