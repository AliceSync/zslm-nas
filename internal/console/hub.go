package console

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type stream struct {
	owner     string
	last      time.Time
	created   time.Time
	connected bool
	conn      io.ReadWriteCloser
	send      sync.Mutex
}
type Hub struct {
	mu    sync.Mutex
	items map[string]*stream
}

func (h *Hub) Add(owner string, conn io.ReadWriteCloser) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.items == nil {
		h.items = map[string]*stream{}
	}
	if len(h.items) >= 12 {
		conn.Close()
		return "", errors.New("控制台会话已满")
	}
	key := secure.Random(24)
	now := time.Now()
	h.items[key] = &stream{owner: owner, conn: conn, last: now, created: now}
	return key, nil
}
func (h *Hub) get(owner, key string, connect bool) (*stream, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.items[key]
	if s == nil || owner != s.owner || connect && s.connected {
		return nil, os.ErrPermission
	}
	if connect {
		s.connected = true
	}
	s.last = time.Now()
	return s, nil
}
func (h *Hub) Send(owner, key string, body []byte, cols, rows int) error {
	s, e := h.get(owner, key, false)
	if e != nil {
		return e
	}
	s.send.Lock()
	defer s.send.Unlock()
	if cols > 0 {
		if t, ok := s.conn.(*term); ok {
			return t.Resize(cols, rows)
		}
		return nil
	}
	if len(body) == 0 || len(body) > 64<<10 {
		return errors.New("输入长度错误")
	}
	timer := time.AfterFunc(10*time.Second, func() { h.Close(owner, key) })
	defer timer.Stop()
	n, e := s.conn.Write(body)
	if e == nil && n != len(body) {
		e = io.ErrShortWrite
	}
	if e != nil {
		h.Close(owner, key)
	}
	return e
}
func (h *Hub) Read(ctx context.Context, owner, key string, w http.ResponseWriter) error {
	s, e := h.get(owner, key, true)
	if e != nil {
		return e
	}
	defer h.Close(owner, key)
	stop := context.AfterFunc(ctx, func() { h.Close(owner, key) })
	defer stop()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	w.WriteHeader(200)
	if e = rc.Flush(); e != nil {
		return nil
	}
	buf := make([]byte, 128<<10)
	for {
		n, e := s.conn.Read(buf)
		if n > 0 {
			rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := w.Write(buf[:n]); err != nil || rc.Flush() != nil {
				return nil
			}
			rc.SetWriteDeadline(time.Time{})
		}
		if e != nil {
			return nil
		}
	}
}
func (h *Hub) Close(owner, key string) {
	h.mu.Lock()
	s := h.items[key]
	if s == nil || s.owner != owner {
		h.mu.Unlock()
		return
	}
	delete(h.items, key)
	h.mu.Unlock()
	s.conn.Close()
}
func (h *Hub) Sweep(valid func(string) bool) {
	h.mu.Lock()
	var expired []*stream
	for id, s := range h.items {
		if !valid(s.owner) || time.Since(s.last) > 15*time.Minute || time.Since(s.created) > 4*time.Hour || !s.connected && time.Since(s.created) > 30*time.Second {
			delete(h.items, id)
			expired = append(expired, s)
		}
	}
	h.mu.Unlock()
	for _, s := range expired {
		s.conn.Close()
	}
}
