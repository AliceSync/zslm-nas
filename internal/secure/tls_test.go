package secure

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCertificateLifecycle(t *testing.T) {
	d := t.TempDir()
	cert, key := filepath.Join(d, "cert"), filepath.Join(d, "key")
	pair, f, err := Certificate(cert, key, true)
	if err != nil || len(f) != 64 {
		t.Fatal(err, f)
	}
	if err = pair.Leaf.VerifyHostname("localhost"); err != nil {
		t.Fatal(err)
	}
	if _, next, err := Certificate(cert, key, true); err != nil || next != f {
		t.Fatal("unexpected rotation", err)
	}
	if err = os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Certificate(cert, key, false); err == nil {
		t.Error("world-readable key")
	}
	if err = os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Certificate(cert, key, true); err == nil {
		t.Error("partial pair was replaced")
	}
}

func TestExternalCertificateCannotStallWeb(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
	if _, _, err := Certificate(cert, key, true); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		w, err := NewWebTLS(dir, pipe, key)
		done <- err == nil && w.Status().Local && w.Status().Warning != ""
	}()
	select {
	case valid := <-done:
		if !valid {
			t.Fatal("expected a usable local pair and an external certificate warning")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a named pipe blocked the HTTPS listener")
	}
	if _, _, err := Certificate(pipe, key, false); err == nil {
		t.Fatal("unexpectedly accepted a pipe")
	}
	st, err := os.Lstat(pipe)
	if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("overwrote external source")
	}
	if err := os.Truncate(cert, (1<<20)+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readTLSFile(cert, false); err == nil {
		t.Fatal("accepted oversized certificate")
	}
}

func TestLocalNames(t *testing.T) {
	for _, bad := range []string{"", "主机", "x..net", "-name", "name-", "*.home", "192.168.0.5", "a\x00b", strings.Repeat("x", 64)} {
		if names := localNames(bad); len(names) != 1 || names[0] != "localhost" {
			t.Errorf("unsafe hostname %q: %v", bad, names)
		}
	}
	if got := strings.Join(localNames("Test-NAS"), " "); got != "localhost test-nas test-nas.local" {
		t.Error(got)
	}
	if got := strings.Join(localNames("Node.example."), " "); got != "localhost node.example" {
		t.Error(got)
	}
}
