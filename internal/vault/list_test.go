package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestDirectoryPagesAndAccess(t *testing.T) {
	fs := setup(t)
	root := filepath.Join(fs.base, "one", "data")
	for i := 0; i < 700; i++ {
		if e := os.WriteFile(filepath.Join(root, fmt.Sprintf("相片-%d", i)), nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := fs.Policy(nil, false, func(d *model.State) error {
		d.Rules = append(d.Rules, model.Rule{Subject: "user:bob", Path: "/one/相片-3", Deny: model.Browse})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	seen := map[string]bool{}
	cursor := ""
	first := ""
	for i := 0; i < 10; i++ {
		page, e := fs.Page(ctx, "bob", "/one", cursor, 101)
		if e != nil {
			t.Fatal(e)
		}
		if len(page.Items) > 101 || page.Current.Path != "/one" {
			t.Fatal("page incomplete")
		}
		for _, v := range page.Items {
			if seen[v.Name] || v.Name == "相片-3" {
				t.Fatal("duplicate or restricted", v)
			}
			seen[v.Name] = true
		}
		if i == 0 {
			first = page.Next
		}
		cursor = page.Next
		if cursor == "" {
			break
		}
	}
	if len(seen) != 699 || first == "" || cursor != "" {
		t.Fatal(len(seen), first, cursor)
	}
	if _, e := fs.Page(ctx, "bob", "/two", first, 100); !errors.Is(e, os.ErrPermission) {
		t.Fatal("cross-volume cursor", e)
	}
	if _, e := fs.Page(ctx, "bob", "/one", "not a valid cursor", 100); !errors.Is(e, ErrPath) {
		t.Fatal(e)
	}
	if e := fs.Mkdir("bob", "/one/added"); e != nil {
		t.Fatal(e)
	}
	if _, e := fs.Page(ctx, "bob", "/one", first, 100); !errors.Is(e, ErrChanged) {
		t.Fatal("stale page", e)
	}
}
func TestNoNetworkCallbackUnderVaultLock(t *testing.T) {
	fs := setup(t)
	ok(t, fs.Mkdir("bob", "/one/dir"))
	n := 0
	e := fs.Each(context.Background(), "bob", "/one", func(v Entry) error {
		n++
		return fs.Mkdir("admin", "/one/new")
	})
	if !errors.Is(e, ErrChanged) || n != 1 {
		t.Fatal("accepted mixed directory", e, n)
	}
}
func TestDirectoryVersionIndependentOfTimestamp(t *testing.T) {
	fs := setup(t)
	dir := filepath.Join(fs.base, "one", "data")
	before, e := fs.Stat("bob", "/one")
	if e != nil {
		t.Fatal(e)
	}
	ok(t, fs.Mkdir("bob", "/one/added"))
	ok(t, os.Chtimes(dir, before.Modified, before.Modified))
	after, e := fs.Stat("bob", "/one")
	if e != nil || after.ETag == before.ETag {
		t.Fatalf("stale tag %q: %v", after.ETag, e)
	}
}

func TestLargeDirectory(t *testing.T) {
	if testing.Short() {
		t.Skip("large directory")
	}
	fs := setup(t)
	root := filepath.Join(fs.base, "one", "data")
	for i := 0; i < maxEntries+5; i++ {
		if e := os.WriteFile(filepath.Join(root, fmt.Sprintf("file-%05d", i)), nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	total := 0
	cursor := ""
	for {
		page, err := fs.Page(context.Background(), "admin", "/one", cursor, 1000)
		if err != nil {
			t.Fatal(err)
		}
		total += len(page.Items)
		cursor = page.Next
		if cursor == "" {
			break
		}
		if total > maxEntries+5 {
			t.Fatal("unstable cursor")
		}
	}
	if total != maxEntries+5 {
		t.Fatal(total)
	}
}
