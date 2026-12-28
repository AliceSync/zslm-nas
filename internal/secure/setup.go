package secure

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// SetupCode is also used by a local privileged reader. Validate the opened
// descriptor itself and refuse links, other owners, special files and stale
// tokens. Only the exact format written by the web service is accepted.
func SetupCode(dir string, uid int) (string, error) {
	bad := errors.New("初始化码不可用，请确认服务已启动且尚未配置")
	if _, err := os.Lstat(filepath.Join(dir, "policy.json.initialized")); !errors.Is(err, os.ErrNotExist) {
		return "", bad
	}
	f, e := os.OpenFile(filepath.Join(dir, "bootstrap.key"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", bad
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != 49 {
		return "", bad
	}
	st := info.Sys().(*syscall.Stat_t)
	if int(st.Uid) != uid || st.Nlink != 1 {
		return "", bad
	}
	b, e := io.ReadAll(io.LimitReader(f, 50))
	if e != nil || len(b) != 49 || b[48] != '\n' || !Hex(string(b[:48]), 24) {
		return "", bad
	}
	return string(b[:48]), nil
}
