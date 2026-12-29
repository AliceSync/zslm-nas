package host

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/local"
)

type Importer interface {
	ImportPackage(context.Context, string, io.Reader) (Reply, error)
}

func (m *Machine) ImportPackage(_ context.Context, digest string, r io.Reader) (Reply, error) {
	st, e := m.market.Import(r, digest)
	return Reply{Market: &st}, e
}
func (d *Demo) ImportPackage(_ context.Context, digest string, r io.Reader) (Reply, error) {
	st, e := d.market.Import(r, digest)
	return Reply{Market: &st}, e
}
func (c *Client) ImportPackage(ctx context.Context, digest string, r io.Reader) (Reply, error) {
	req, e := http.NewRequestWithContext(ctx, "POST", "http://local/package", io.LimitReader(r, int64(gnapp.MaxBundle)+1))
	if e != nil {
		return Reply{}, e
	}
	req.Header.Set("X-Bundle-SHA256", digest)
	return c.submit(req)
}

func openAppRoot(base, name string, demo bool) (*os.File, error) {
	if !volumeName.MatchString(name) || name == "local" {
		return nil, local.ErrVolume
	}
	root, err := os.OpenFile(filepath.Join(base, name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, local.ErrVolume
	}
	info, err := root.Stat()
	if err != nil || !demo && (info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0) {
		root.Close()
		return nil, local.ErrVolume
	}
	return root, nil
}
func (m *Machine) openAppVolume(name string) (*os.File, error) {
	root, e := openAppRoot(m.volumes, name, false)
	if e != nil {
		return nil, e
	}
	info, _ := root.Stat()
	data, err := os.Lstat(fmt.Sprintf("/proc/self/fd/%d/data", root.Fd()))
	if err != nil || info == nil || data.Sys().(*syscall.Stat_t).Dev != info.Sys().(*syscall.Stat_t).Dev || !m.registry.Match(name, data, m.uid, m.gid) {
		root.Close()
		return nil, local.ErrVolume
	}
	return root, nil
}
