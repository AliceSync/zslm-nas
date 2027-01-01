package local

import (
	"os"
	"strings"
	"testing"
)

func TestGateFailsClosed(t *testing.T) {
	r := Registry(t.TempDir())
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	data, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	defer data.Close()
	if _, err := r.Identity("pool", data); err == nil {
		t.Fatal("unregistered directory")
	}
	info, _ := data.Stat()
	tag, e := stamp(info, os.Geteuid(), os.Getegid())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(r.file("pool"), []byte(tag), 0600); e != nil {
		t.Fatal(e)
	}
	if _, err := r.Identity("pool", data); err == nil {
		t.Fatal("accepted unbound publication")
	}
	id := strings.Repeat("ab", 32)
	if e = os.WriteFile(r.file("pool"), []byte(tag+id), 0600); e != nil {
		t.Fatal(e)
	}
	if !r.HasMarker("pool") || r.HasMarker("missing") || r.HasMarker("../pool") || r.HasMarker("local") {
		t.Fatal("bad publication marker")
	}
	if got, err := r.Identity("pool", data); err != nil || got != id {
		t.Fatal(got, err)
	}
	if !r.Match("pool", info, os.Geteuid(), os.Getegid(), id) || r.Match("pool", info, os.Geteuid(), os.Getegid(), strings.Repeat("cd", 32)) {
		t.Fatal("publication must match the expected registration")
	}
	other, e := os.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	for name, fd := range map[string]*os.File{"pool": other, "other": data, "../pool": data} {
		if _, err := r.Identity(name, fd); err == nil {
			t.Error("wrong volume or inode")
		}
	}
	if e = data.Chmod(0755); e != nil {
		t.Fatal(e)
	}
	if _, err := r.Identity("pool", data); err == nil {
		t.Error("wrong mode")
	}
	if err := r.Revoke("pool"); err != nil || r.HasMarker("pool") {
		t.Fatal("stale publication", err)
	}
}
