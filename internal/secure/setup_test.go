package secure

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetupCodeDescriptor(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bootstrap.key")
	code := Random(24)
	save := func(b string) {
		t.Helper()
		if e := Replace(file, []byte(b+"\n")); e != nil {
			t.Fatal(e)
		}
	}
	reject := func() {
		t.Helper()
		if _, e := SetupCode(dir, os.Getuid()); e == nil {
			t.Fatal("accepted invalid token file")
		}
	}
	reject()
	save(code)
	if v, e := SetupCode(dir, os.Getuid()); e != nil || v != code {
		t.Fatal("valid code rejected", e)
	}
	if _, e := SetupCode(dir, os.Getuid()+1); e == nil {
		t.Fatal("wrong owner")
	}
	if e := os.Chmod(file, 0640); e != nil {
		t.Fatal(e)
	}
	reject()
	save(code + "x")
	reject()
	save(code)
	link := filepath.Join(dir, "link")
	if e := os.Link(file, link); e != nil {
		t.Fatal(e)
	}
	reject()
	if e := os.Remove(file); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(link, file); e != nil {
		t.Fatal(e)
	}
	reject()
	save(code)
	if e := Replace(filepath.Join(dir, "policy.json.initialized"), []byte("initialized\n")); e != nil {
		t.Fatal(e)
	}
	reject()
}
