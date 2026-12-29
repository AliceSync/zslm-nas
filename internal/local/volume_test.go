package local

import (
	"os"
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
	if r.Verify("pool", data) == nil {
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
	if !r.HasMarker("pool") || r.HasMarker("missing") || r.HasMarker("../pool") || r.HasMarker("local") {
		t.Fatal("bad publication marker")
	}
	if e = r.Verify("pool", data); e != nil {
		t.Fatal(e)
	}
	other, e := os.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if r.Verify("pool", other) == nil || r.Verify("other", data) == nil || r.Verify("../pool", data) == nil {
		t.Error("wrong volume or inode")
	}
	if e = data.Chmod(0755); e != nil {
		t.Fatal(e)
	}
	if r.Verify("pool", data) == nil {
		t.Error("wrong mode")
	}
	if err := r.Revoke("pool"); err != nil || r.HasMarker("pool") {
		t.Fatal("stale publication", err)
	}
}
