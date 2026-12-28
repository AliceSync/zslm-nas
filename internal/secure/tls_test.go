package secure

import (
	"os"
	"path/filepath"
	"testing"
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
