package link

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	ControlPath = "/run/zslm-nas-link/control.sock"
	IngressPath = "/run/zslm-nas-plugins/relay.sock"
	StateDir    = "/var/lib/zslm-nas-link"
)

type Message struct {
	Kind string `json:"kind"`
	Welcome
	Origin string `json:"origin,omitempty"`
}
type answer struct {
	OK      bool            `json:"ok"`
	Profile *netcfg.Profile `json:"profile,omitempty"`
}

func writeJSON(w io.Writer, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > 65535 {
		return os.ErrInvalid
	}
	_, e = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
	return e
}
func readJSON(r io.Reader, dst any, max uint32) error {
	var size [4]byte
	if _, e := io.ReadFull(r, size[:]); e != nil {
		return e
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > max {
		return os.ErrInvalid
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return e
	}
	return secure.Decode(bytes.NewReader(b), dst)
}
func ReadMessage(c net.Conn) (Message, error) {
	var m Message
	e := readJSON(c, &m, 1536)
	return m, e
}
func Reply(c net.Conn, ok bool, p *netcfg.Profile) error { return writeJSON(c, answer{ok, p}) }

type Socket struct {
	Path string
	UID  int
}

func (s Socket) dial(ctx context.Context) (net.Conn, error) {
	c, e := local.Dial(ctx, s.Path)
	if e != nil {
		return nil, ErrConnection
	}
	if s.UID < 0 || local.PeerUID(c) != s.UID {
		c.Close()
		return nil, os.ErrPermission
	}
	return c, nil
}
func (s Socket) ask(ctx context.Context, m Message) (net.Conn, *netcfg.Profile, error) {
	c, e := s.dial(ctx)
	if e != nil {
		return nil, nil, e
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(7 * time.Second))
	var a answer
	if writeJSON(c, m) != nil || readJSON(c, &a, 65535) != nil {
		c.Close()
		return nil, nil, ErrConnection
	}
	if !a.OK {
		c.Close()
		return nil, nil, ErrPolicy
	}
	c.SetDeadline(time.Time{})
	return c, a.Profile, nil
}
func (s Socket) Begin(ctx context.Context, w Welcome) (net.Conn, error) {
	c, _, e := s.ask(ctx, Message{Kind: "lease", Welcome: w})
	return c, e
}
func (s Socket) Open(ctx context.Context, w Welcome, ip string) (net.Conn, error) {
	c, _, e := s.ask(ctx, Message{Kind: "stream", Welcome: w, Origin: ip})
	return c, e
}
func (s Socket) Network(ctx context.Context) (netcfg.Profile, error) {
	c, p, e := s.ask(ctx, Message{Kind: "profile"})
	if e != nil {
		return netcfg.Profile{}, e
	}
	c.Close()
	if p == nil {
		return netcfg.Profile{}, ErrConnection
	}
	return p.Normalized()
}

// Command is used only by the local NAS Web handler after authorization.
func (s Socket) Command(ctx context.Context, v Command) (Status, error) {
	var out Status
	data, e := json.Marshal(v)
	if e != nil {
		return out, e
	}
	h := local.Client(s.Path)
	defer h.CloseIdleConnections()
	tr := h.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return s.dial(ctx) }
	h.Timeout = 15 * time.Second
	req, e := http.NewRequestWithContext(ctx, "POST", "http://local/control", bytes.NewReader(data))
	if e != nil {
		return out, e
	}
	res, e := h.Do(req)
	if e != nil {
		return out, ErrConnection
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || secure.Decode(io.LimitReader(res.Body, 16384), &out) != nil {
		return out, ErrConnection
	}
	return out, nil
}
