package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCommandGuardrails(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"agent", "unexpected"}, {"version", "x"}, {"setup-code", "x"}, {"worker"}, {"worker", "index", "other"},
		{"demo", "-listen", ":8080"}, {"demo", "-listen", "localhost:80"}, {"demo", "-listen", "0.0.0.0:9090"},
		{"demo", "-listen", "[::]:9090"}, {"demo", "-listen", "192.168.0.2:9090"}, {"demo", "-listen", "example.com:9080"},
		{"demo", "-listen", "127.0.0.1"}, {"demo", "extra"}, {"serve", "extra"},
	} {
		if e := run(args); e == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if e := run([]string{"version"}); e != nil {
		t.Fatal(e)
	}
	if _, _, e := ids("root"); e == nil {
		t.Fatal("root as service account")
	}
}
func TestDemoShutdown(t *testing.T) {
	dir := t.TempDir()
	// UNIX socket paths are limited to 108 bytes.
	if len(filepath.Join(dir, "go-nas-demo-0123456789", "demo.sock")) >= 108 {
		t.Skip("long test directory")
	}
	t.Setenv("TMPDIR", dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := frontend(ctx, true, []string{"-listen", "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatal("leaked temporary data", files, err)
	}
}
