package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestPagedSearchAcrossHomes(t *testing.T) {
	fs := setup(t)
	ctx := t.Context()
	var paths []Entry
	for _, pool := range []string{"one", "two"} {
		dir := filepath.Join(fs.base, pool, "data")
		for i := range 4 {
			branch := filepath.Join(dir, fmt.Sprintf("项目%d", i), "子目录", "多层")
			ok(t, os.MkdirAll(branch, 0700))
			for j := range 69 {
				ok(t, os.WriteFile(filepath.Join(branch, fmt.Sprintf("项目%03d.IMG", j)), nil, 0600))
			}
		}
		v, e := fs.Stat("admin", "/"+pool)
		ok(t, e)
		paths = append(paths, v)
	}
	seen := map[string]bool{}
	var token string
	for n := 0; ; n++ {
		p, e := fs.SearchPage(ctx, "admin", paths, "项目", token, 17)
		ok(t, e)
		if n > 45 || len(p.Items) > 17 {
			t.Fatal("search did not terminate", n)
		}
		for _, entry := range p.Items {
			if seen[entry.Path] || !strings.Contains(entry.Path, "项目") {
				t.Fatal("repeated or unexpected", entry)
			}
			seen[entry.Path] = true
		}
		if n == 0 {
			for _, params := range []struct {
				who, term string
				roots     []Entry
			}{{"admin", "IMG", paths}, {"bob", "项目", paths[:1]}, {"admin", "项目", paths[1:]}} {
				if _, e = fs.SearchPage(ctx, params.who, params.roots, params.term, p.Next, 17); !errors.Is(e, ErrChanged) {
					t.Fatal("cross-scope cursor accepted", e)
				}
			}
		}
		token = p.Next
		if token == "" {
			break
		}
	}
	if len(seen) != 560 {
		t.Fatal("incomplete recursive results", len(seen))
	}
}

func TestPagedSearchCannotResumeStaleOrHidden(t *testing.T) {
	fs := setup(t)
	ctx := t.Context()
	for _, name := range []string{"目标", "隐藏"} {
		dir := filepath.Join(fs.base, "one", "data", name)
		ok(t, os.MkdirAll(dir, 0700))
		for i := range 6 {
			ok(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("命中%d", i)), nil, 0600))
		}
	}
	ok(t, fs.Policy(nil, false, func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Subject: "user:bob", Path: "/one/隐藏", Deny: model.Browse})
		return nil
	}))
	v, e := fs.Stat("bob", "/one")
	ok(t, e)
	search := func(token string) (Page, error) { return fs.SearchPage(ctx, "bob", []Entry{v}, "命中", token, 3) }
	p, e := search("")
	ok(t, e)
	raw, e := base64.RawURLEncoding.DecodeString(p.Next)
	ok(t, e)
	if len(p.Items) != 3 || p.Next == "" || strings.Contains(string(raw), "隐藏") {
		t.Fatal("unexpected anchor", p)
	}
	page, e := search(p.Next)
	ok(t, e)
	if len(page.Items) != 3 || page.Next != "" {
		t.Fatal("hidden entry visible")
	}
	dir := filepath.Join(fs.base, "one", "data", "目标")
	ok(t, os.WriteFile(filepath.Join(dir, "变化"), nil, 0600))
	if _, e = search(p.Next); !errors.Is(e, ErrChanged) {
		t.Fatal("modified ancestor accepted", e)
	}
	p, e = search("")
	ok(t, e)
	ok(t, fs.Policy(nil, false, func(s *model.State) error {
		s.Rules = append(s.Rules, model.Rule{Subject: "user:bob", Path: "/one/目标", Deny: model.Browse})
		return nil
	}))
	if _, e = search(p.Next); !errors.Is(e, ErrChanged) {
		t.Fatal("revoked cursor accepted", e)
	}
	stopctx, stop := context.WithCancel(ctx)
	stop()
	if _, e = fs.SearchPage(stopctx, "bob", []Entry{v}, "命中", "", 2); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
