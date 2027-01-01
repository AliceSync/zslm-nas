package model

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestPaths(t *testing.T) {
	for _, p := range []string{"", "a", "//data", "/data/", "/data/../secret", "/data/./a", "/data/.zslmnas-trash", "/data/xy\u202e.txt", "/data/foo\x00", "/z\\t", "/Aa", "/data/a\nb"} {
		if Clean(p) {
			t.Errorf("unsafe: %q", p)
		}
	}
	for _, p := range []string{"/", "/data", "/data/.config", "/data/资料/青空 7.jpeg"} {
		if !Clean(p) {
			t.Errorf("rejected %q", p)
		}
	}
	if Under("/vol/a", "/vol/ab") {
		t.Fatal("prefix confusion")
	}
}

func TestACLAndPersistence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	pw := secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}
	err = s.Update(func(v *State) error {
		v.Users["admin"] = Account{Role: "admin", Revision: 1, Password: pw}
		v.Users["mei"] = Account{Role: "member", Revision: 1, Password: pw, Groups: []string{"media"}}
		v.Users["mon"] = Account{Role: "member", Revision: 1, Password: pw, Groups: []string{"media"}}
		v.Groups = []string{"media"}
		v.Rules = []Rule{{Subject: "user:mon", Path: "/", Deny: Create | Write | Delete}, {Subject: "group:media", Path: "/local", Allow: All, Deny: 0}, {Subject: "user:mei", Path: "/local/p", Allow: 0, Deny: Read | Delete}, {Subject: "user:mei", Path: "/local/p/k", Allow: Read, Deny: 0}, {Subject: "*", Path: "/local/no", Allow: 0, Deny: Browse}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err = Open(file)
	if err != nil {
		t.Fatal(err)
	}
	d := s.Snapshot()
	for _, v := range []struct {
		who, p string
		need   Access
		ok     bool
	}{
		{"admin", "/local/no", All, true}, {"mei", "/local/no/x", Read, false}, {"mei", "/local/p/k", Read, false},
		{"mei", "/local/p", Write, true}, {"mei", "/local/pf", Read, true}, {"mei", "/locals", Read, false},
		{"mon", "/local/x", Read, true}, {"mon", "/local", Create, false}, {"guest", "/", Browse, false},
		{"plugin:index", "/local", Browse, false}, {"plugin:index", "/local", Read, false},
		{"plugin:index", "/local/no", Browse, false}, {"plugin:index", "/local2", Browse, false},
	} {
		if got := d.Can(v.who, v.p, v.need); got != v.ok {
			t.Errorf("case %+v got %v", v, got)
		}
	}
	if err = s.Update(func(v *State) error { delete(v.Users, "admin"); return nil }); err == nil {
		t.Error("removed last admin")
	}
	if err = s.Update(func(v *State) error { v.Groups = nil; return errors.New("abort") }); err == nil || s.Snapshot() != d || len(d.Groups) != 1 {
		t.Error("partial update")
	}
}

func TestEffectiveAccessExplanation(t *testing.T) {
	s := State{
		Users: map[string]Account{
			"receiver":  {Role: "member", Groups: []string{"team"}},
			"spectator": {Role: "member", Groups: []string{"team"}},
			"locked":    {Role: "member", Disabled: true},
			"owner":     {Role: "admin"},
		},
		Rules: []Rule{
			{Subject: "user:spectator", Path: "/", Deny: Create | Write | Delete},
			{Subject: "group:team", Path: "/docs", Allow: All, Deny: 0},
			{Subject: "*", Path: "/docs/restricted", Allow: 0, Deny: Write | Delete},
			{Subject: "group:team", Path: "/other/subfolder", Allow: All, Deny: 0},
			{Subject: "user:receiver", Path: "/docs/index/private", Allow: 0, Deny: Browse},
			{Subject: "user:receiver", Path: "/reports", Allow: Browse | Create},
		},
	}
	for _, test := range []struct {
		who, p  string
		want    Access
		blocked string
	}{
		{"receiver", "/docs/restricted", Browse | Read | Create, ""},
		{"receiver", "/other/subfolder", 0, "/other"},
		{"spectator", "/docs", Browse | Read, ""},
		{"locked", "/docs", 0, ""},
		{"owner", "/docs/restricted", All, ""},
		{"plugin:index", "/reports", 0, ""},
		{"plugin:index", "/docs/index/private/log", 0, ""},
		{"plugin:index", "/docs", 0, ""},
	} {
		d := s.Explain(test.who, test.p)
		if d.Effective != test.want || d.MissingBrowse != test.blocked {
			t.Errorf("%v : %+v", test, d)
		}
		if (test.want&Browse != 0) != s.Can(test.who, test.p, Browse) {
			t.Fatal("authorization divergence")
		}
	}
	d := s.Explain("receiver", "/docs/restricted")
	if len(d.Matches) != 2 || d.Denied != (Write|Delete) || d.Granted != All {
		t.Fatal(d)
	}
}

func TestParentBrowseOnlyAndInheritedDenial(t *testing.T) {
	s := State{Users: map[string]Account{"mei": {Role: "member", Groups: []string{"family"}}}, Rules: []Rule{
		{Subject: "group:family", Path: "/data", Allow: Browse, SelfOnly: true},
		{Subject: "group:family", Path: "/data/homes", Allow: Browse, SelfOnly: true, Deny: Delete},
		{Subject: "user:mei", Path: "/data/homes/mei", Allow: All},
	}}
	for _, p := range []string{"/data", "/data/homes"} {
		if !s.Can("mei", p, Browse) || s.Rights("mei", p) != Browse {
			t.Errorf("cannot traverse %s", p)
		}
	}
	for _, p := range []string{"/data/backup", "/data/homes/mei2", "/data/homes/other/private.txt"} {
		if s.Can("mei", p, Browse) || s.Explain("mei", p).Effective != 0 {
			t.Errorf("leaked %s", p)
		}
	}
	p := "/data/homes/mei/private.txt"
	got := s.Explain("mei", p)
	if !s.Can("mei", p, All&^Delete) || s.Can("mei", p, Delete) || got.Denied != Delete || len(got.Matches) != 2 || got.Matches[0].Allow != 0 {
		t.Fatalf("unexpected %+v", got)
	}
}

func TestRejectUnknownRoleOnOpen(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	pw := secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}
	d := State{Schema: 1, Users: map[string]Account{"adm": {Role: "admin", Revision: 1, Password: pw}, "readonly": {Role: "unrecognized", Revision: 1, Password: pw}}, Tools: map[string]ToolPlan{}, Rules: []Rule{{Subject: "user:readonly", Path: "/", Allow: All}}}
	if err := secure.Save(file, d); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(file); err == nil {
		t.Fatal("unknown role accepted")
	}
	var raw State
	if e := secure.Load(file, &raw); e != nil || raw.Users["readonly"].Role != "unrecognized" {
		t.Fatal("invalid policy rewritten")
	}
}

func TestMissingPreferenceDoesNotReopenSetup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	s, e := Open(file)
	if e != nil {
		t.Fatal(e)
	}
	e = s.Update(func(d *State) error {
		d.Users["alice"] = Account{Role: "admin", Revision: 1, Password: secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	old := *s.Snapshot()
	old.HomePool = "absent"
	if e = secure.Save(file, old); e != nil {
		t.Fatal(e)
	}
	s, e = Open(file)
	if e != nil || !s.MissingPreference() || s.Snapshot().HomePool != "" || len(s.Snapshot().Homes("alice")) != 0 || s.Snapshot().Users["alice"].Role != "admin" {
		t.Fatal("login depends on unavailable storage", e)
	}
	if e = s.Update(func(d *State) error { d.HomePool = "absent"; return nil }); e == nil {
		t.Fatal("accepted an unregistered preference on save")
	}
}
