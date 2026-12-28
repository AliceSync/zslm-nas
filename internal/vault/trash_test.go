package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestBinPagesAcrossVolumes(t *testing.T) {
	fs := setup(t)
	ctx := context.Background()
	for i, vol := range []string{"one", "one", "one", "two", "two", "two", "two"} {
		p := fmt.Sprintf("/%s/f%d", vol, i)
		ok(t, fs.Mkdir("admin", p))
		who := "admin"
		if i < 2 {
			who = "bob"
		}
		_, err := fs.Trash(who, p)
		ok(t, err)
	}
	seen := map[string]bool{}
	cursor := ""
	var first string
	for n := 0; n < 4; n++ {
		page, e := fs.BinPage(ctx, "admin", cursor, 2)
		ok(t, e)
		if n == 0 {
			first = page.Next
		}
		for _, v := range page.Items {
			if seen[v.ID] {
				t.Fatalf("duplicate %v", v)
			}
			seen[v.ID] = true
		}
		if n < 3 && len(page.Items) != 2 {
			t.Fatal(page)
		}
		cursor = page.Next
	}
	if len(seen) != 7 || cursor != "" {
		t.Fatal(seen, cursor)
	}
	page, e := fs.BinPage(ctx, "bob", "", 3)
	ok(t, e)
	if len(page.Items) != 2 || page.Next != "" {
		t.Fatal(page)
	}
	for _, v := range page.Items {
		if v.User != "bob" {
			t.Fatal(v)
		}
	}
	ok(t, fs.Restore("admin", first, false))
	if _, e = fs.BinPage(ctx, "admin", first, 2); !errors.Is(e, ErrChanged) {
		t.Fatal("stale cursor", e)
	}
	for _, bad := range []string{"../two:bad", "one", "one:../../../../", "two:1"} {
		if _, e = fs.BinPage(ctx, "admin", bad, 2); !errors.Is(e, ErrPath) {
			t.Fatal(bad, e)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = fs.BinPage(ctx, "admin", "", 1); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

func TestBinPageVisibilityAndNoRawEntryCutoff(t *testing.T) {
	fs := setup(t)
	ctx := context.Background()
	ok(t, fs.Mkdir("admin", "/one/unshared"))
	unshared, e := fs.Trash("admin", "/one/unshared")
	ok(t, e)
	if _, e = fs.BinPage(ctx, "bob", unshared.ID, 1); !errors.Is(e, ErrChanged) {
		t.Fatal("used another account's cursor", e)
	}
	if testing.Short() {
		return
	}
	// A large set of unrecognized entries must not make legitimate items inaccessible.
	root := filepath.Join(fs.base, "one", "data", binName)
	for i := 0; i < maxEntries+1; i++ {
		f, err := os.Create(filepath.Join(root, fmt.Sprintf("broken-%d", i)))
		ok(t, err)
		ok(t, f.Close())
	}
	ok(t, fs.Mkdir("bob", "/one/visible"))
	tr, e := fs.Trash("bob", "/one/visible")
	ok(t, e)
	page, e := fs.BinPage(ctx, "bob", "", 1)
	ok(t, e)
	if len(page.Items) != 1 || page.Items[0].ID != tr.ID || page.Next != "" {
		t.Fatal(page)
	}
	ok(t, fs.Restore("bob", tr.ID, false))
}

func TestPurgeKeepsExclusiveReservation(t *testing.T) {
	fs := setup(t)
	ok(t, fs.Mkdir("bob", "/one/large"))
	dir := filepath.Join(fs.base, "one", "data", "large")
	for n := 0; n < 640; n++ {
		f, e := os.Create(filepath.Join(dir, fmt.Sprintf("%04d", n)))
		ok(t, e)
		ok(t, f.Close())
	}
	tr, e := fs.Trash("bob", "/one/large")
	ok(t, e)
	fs.purging = map[string]bool{tr.ID: true}
	if e = fs.Restore("bob", tr.ID, false); !errors.Is(e, ErrPurgeBusy) {
		t.Fatal("restored active purge", e)
	}
	page, e := fs.BinPage(t.Context(), "admin", "", 25)
	ok(t, e)
	if len(page.Items) != 0 {
		t.Fatal("partially removed entry visible")
	}
	delete(fs.purging, tr.ID)
	ok(t, fs.Restore("bob", tr.ID, true))
	if len(fs.purging) != 0 {
		t.Error("stale reservation")
	}
	items, e := os.ReadDir(filepath.Join(fs.base, "one", "data", binName))
	ok(t, e)
	if len(items) != 0 {
		t.Fatal("leftovers", items)
	}
}
