package host

import (
	"context"
	"io"
	"net/http"

	"github.com/AliceSync/go-nas/gnapp"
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
