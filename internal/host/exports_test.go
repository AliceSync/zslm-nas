package host

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestPoolBindDependency(t *testing.T) {
	d := filepath.Join(t.TempDir(), "smb")
	if usesPool(d, "cloud") {
		t.Fatal("absent root treated as active")
	}
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	if !usesPool(d, "cloud") {
		t.Fatal("unknown state must block destructive changes")
	}
	path := filepath.Join(d, "volumes.json")
	for _, tt := range []struct {
		names []string
		used  bool
	}{
		{nil, true}, {[]string{"local", "cloud"}, true}, {[]string{"local", "green"}, false}, {[]string{""}, true},
	} {
		if err := secure.Save(path, tt.names); err != nil {
			t.Fatal(err)
		}
		if usesPool(d, "cloud") != tt.used {
			t.Fatal(tt.names)
		}
	}
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if !usesPool(d, "cloud") {
		t.Fatal("broken dependency list ignored")
	}
}
