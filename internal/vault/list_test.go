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
	// An empty batch is not EOF. A sparse filter must be resumable across
	// unrelated files, even when no result exists anywhere in the tree.
	dir, err := fs.Stat("admin", "/one")
	ok(t, err)
	for _, fetch := range []func(string) (Page, error){
		func(c string) (Page, error) {
			return fs.PickPage(t.Context(), "admin", "/one", c, 32, "dir", "不存在")
		},
		func(c string) (Page, error) {
			return fs.SearchPage(t.Context(), "admin", []Entry{dir}, "不存在", c, 32)
		},
	} {
		token := ""
		for n := 1; ; n++ {
			page, err := fetch(token)
			ok(t, err)
			if len(page.Items) != 0 || n > 8 {
				t.Fatal("unexpected sparse batch", n)
			}
			if page.Next == "" {
				if n != (total+4095)/4096 {
					t.Fatal("skipped sparse batch", n)
				}
				break
			}
			if page.Next == token {
				t.Fatal("stalled cursor")
			}
			token = page.Next
		}
	}
}

func TestPickerFilterAndPage(t *testing.T) {
	fs := setup(t)
	root := filepath.Join(fs.base, "one", "data")
	for i := range 4200 {
		if e := os.WriteFile(filepath.Join(root, fmt.Sprintf("照片-%d", i)), nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, dir := range []string{"家庭相册", "家庭视频", "家庭票据", "私有"} {
		ok(t, os.Mkdir(filepath.Join(root, dir), 0700))
	}
	ok(t, fs.Policy(nil, false, func(d *model.State) error {
		d.Rules = append(d.Rules, model.Rule{Subject: "user:bob", Path: "/one/家庭票据", Deny: model.Browse})
		return nil
	}))
	q := func(token, word string, n int) (Page, error) {
		return fs.PickPage(t.Context(), "bob", "/one", token, n, "dir", word)
	}
	page, e := q("", "家庭", 1)
	ok(t, e)
	if len(page.Items) != 1 || page.Next == "" || page.Items[0].Name == "家庭票据" {
		t.Fatal(page)
	}
	if _, e = q(page.Next, "", 1); !errors.Is(e, ErrChanged) {
		t.Fatal(e)
	}
	next, e := q(page.Next, "家庭", 1)
	ok(t, e)
	if len(next.Items) != 1 || next.Items[0].Name == page.Items[0].Name || next.Items[0].Name == "家庭票据" {
		t.Fatal(next)
	}
	zero, e := q("", "不匹配", 100)
	ok(t, e)
	if len(zero.Items) != 0 || zero.Next == "" {
		t.Fatal(zero)
	}
	end, e := q(zero.Next, "不匹配", 100)
	ok(t, e)
	if len(end.Items) != 0 || end.Next != "" {
		t.Fatal(end)
	}
}
