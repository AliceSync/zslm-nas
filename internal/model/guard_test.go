package model

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestEnrolledPolicyMissingOrInvalid(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.json")
	s, e := Open(file)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Open(file); e != nil {
		t.Fatal(e)
	}
	if e = s.Update(func(d *State) error {
		d.Users["admin"] = Account{Role: "admin", Revision: 1, Password: secure.Password{Salt: secure.Random(16), Sum: secure.Random(32), Iterations: 600000}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if e = s.Update(func(d *State) error { clear(d.Users); return nil }); e == nil {
		t.Fatal("cleared all accounts")
	}
	if _, e = Open(file); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(file); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(file); e == nil {
		t.Fatal("missing policy reinitialized")
	}
	if _, e = os.Lstat(file); !os.IsNotExist(e) {
		t.Fatal("file recreated")
	}
	if e = secure.Save(file, State{Schema: 1, Users: map[string]Account{}, Tools: map[string]ToolPlan{}}); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(file); e == nil {
		t.Fatal("empty enrolled state accepted")
	}
	if e = secure.Save(file, s.Snapshot()); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(file); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(file, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(file); e == nil {
		t.Fatal("world-readable policy accepted")
	}
}
func TestInvalidCredentialRecord(t *testing.T) {
	good := Account{Role: "admin", Revision: 1, Password: secure.Password{Salt: secure.Random(16), Sum: secure.Random(32), Iterations: 600000}, MFA: secure.NewSecret(), LastStep: 33, Recovery: []string{secure.Random(32)}}
	if !validAccount(good) {
		t.Fatal("valid account")
	}
	for i, mutate := range []func(*Account){
		func(a *Account) { a.Password.Iterations = 1 },
		func(a *Account) { a.Password.Sum = "not a digest" },
		func(a *Account) { a.Password.Salt = "" },
		func(a *Account) { a.SFTP = []SFTPDevice{{Hash: "none"}} },
		func(a *Account) { a.MFA = "bad" },
		func(a *Account) { a.LastStep = -1 },
		func(a *Account) { a.Recovery = []string{"plain"} },
		func(a *Account) { a.Recovery = append(a.Recovery, a.Recovery[0]) },
		func(a *Account) { a.MFA = "" },
		func(a *Account) { a.Revision = 0 },
	} {
		a := good
		mutate(&a)
		if validAccount(a) {
			t.Errorf("accepted malformed record %d", i)
		}
	}
}
