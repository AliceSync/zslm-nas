package vault

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestPrivateReportsRequireOriginalPublication(t *testing.T) {
	fs := setup(t)
	id := strings.Repeat("7", 64)
	fs.volumeIdentity = func(pool string, _ *os.File) (string, error) {
		if pool == "one" {
			return id, nil
		}
		return "", os.ErrNotExist
	}
	ok(t, fs.RefreshHomes())
	dir := filepath.Join(fs.base, "one", "system", "tools")
	ok(t, os.MkdirAll(dir, 0700))
	st, e := os.Stat(dir)
	ok(t, e)
	pin := model.ToolStorage{Pool: "one", Registration: id, Inode: st.Sys().(*syscall.Stat_t).Ino}
	open := func(want bool) {
		f, e := fs.OpenReports(pin)
		if f != nil {
			f.Close()
		}
		if (e == nil) != want {
			t.Fatal("pin", want, e)
		}
	}
	open(true)
	if _, e := fs.Stat("admin", "/one/system/tools"); e == nil {
		t.Fatal("private reports exported")
	}
	id = strings.Repeat("8", 64)
	open(false)
	id = pin.Registration
	open(true)
	ok(t, os.Rename(dir, dir+"2"))
	ok(t, os.Mkdir(dir, 0700))
	open(false)
	ok(t, os.Remove(dir))
	ok(t, os.Symlink(dir+"2", dir))
	open(false)
}
