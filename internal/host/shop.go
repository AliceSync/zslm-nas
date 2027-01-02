package host

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

func (m *Machine) Shop(ctx context.Context, c shop.Command, in io.Reader) (shop.Result, error) {
	if m.shop == nil {
		return shop.Result{}, ErrUnavailable
	}
	m.appDataMu.RLock()
	defer m.appDataMu.RUnlock()
	return m.shop.Do(ctx, c, in)
}
func (c *Client) Shop(ctx context.Context, v shop.Command, in io.Reader) (shop.Result, error) {
	b, e := json.Marshal(v)
	if e != nil || len(b) > app.MaxMessage+8192 {
		return shop.Result{}, shop.ErrChanged
	}
	header := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	var body io.Reader = bytes.NewReader(append(header, b...))
	if in != nil {
		body = io.MultiReader(body, io.LimitReader(in, int64(app.MaxBundle)+1))
	}
	req, e := http.NewRequestWithContext(ctx, "POST", "http://local/shop", body)
	if e != nil {
		return shop.Result{}, e
	}
	resp, e := c.http.Do(req)
	if e != nil {
		return shop.Result{}, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return shop.Result{}, errors.New(strings.TrimSpace(string(msg)))
	}
	var result shop.Result
	if e = secure.Decode(io.LimitReader(resp.Body, 5<<20), &result); e != nil {
		return shop.Result{}, ErrUnavailable
	}
	return result, nil
}
func serveStore(w http.ResponseWriter, r *http.Request, api API) {
	h, ok := api.(shop.Transport)
	if !ok {
		http.Error(w, ErrUnavailable.Error(), 503)
		return
	}
	rd := http.MaxBytesReader(w, r.Body, int64(app.MaxBundle)+app.MaxMessage+8192+4)
	var header [4]byte
	if _, e := io.ReadFull(rd, header[:]); e != nil {
		http.Error(w, "header", 400)
		return
	}
	size := int64(binary.BigEndian.Uint32(header[:]))
	var c shop.Command
	if size < 2 || size > app.MaxMessage+8192 || secure.Decode(io.LimitReader(rd, size), &c) != nil {
		http.Error(w, "command", 400)
		return
	}
	var in io.Reader
	if c.Op == "preview" || c.Op == "sync" {
		in = rd
	} else {
		var tail [1]byte
		if n, e := io.ReadFull(rd, tail[:]); n != 0 || e != io.EOF {
			http.Error(w, "payload", 400)
			return
		}
	}
	out, e := h.Shop(r.Context(), c, in)
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
