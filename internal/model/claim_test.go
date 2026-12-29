package model

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestExclusiveFirstAccountAcrossStores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	a, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	claim := func(store *Store, user string) error {
		return store.Update(func(s *State) error {
			s.Users[user] = Account{Role: "admin", Revision: 1, Password: secure.Password{Salt: secure.Random(16), Sum: secure.Random(32), Iterations: 600000}}
			return nil
		})
	}
	if e = claim(a, "first"); e != nil {
		t.Fatal(e)
	}
	if e = claim(b, "second"); !errors.Is(e, ErrClaimed) {
		t.Fatal(e)
	}
	state, e := Open(path)
	if e != nil || len(state.Snapshot().Users) != 1 || state.Snapshot().Users["first"].Role != "admin" {
		t.Fatal("overwrote first account", e)
	}
}
