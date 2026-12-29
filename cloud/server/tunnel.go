package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// A transport is allocated by ConnContext, never looked up by client-supplied
// headers. No other HTTP/2 connection can attach streams to this lease.
type connKey struct{}
type transport struct {
	raw   net.Conn
	until int64 // certificate lifetime cap, including the server certificate
	used  atomic.Bool
	link  *link // protected by Store.mu
}
type visitor struct {
	conn net.Conn
	ip   string
}
type link struct {
	wire     *transport
	device   Device
	host     string
	cancel   context.CancelFunc
	ctx      context.Context
	until    int64
	since    time.Time
	offer    chan visitor
	streams  atomic.Int32
	flows    atomic.Int32
	rx, tx   atomic.Uint64
	clients  map[net.Conn]struct{}
	budgetMu sync.Mutex
	next     time.Time
	timer    *time.Timer
}

func (s *Store) dropLocked(l *link) {
	if s.online[l.device.ID] != l {
		return
	}
	delete(s.online, l.device.ID)
	delete(s.byName, l.host)
	l.wire.link = nil
	if l.timer != nil {
		l.timer.Stop()
	}
	l.cancel()
	l.wire.raw.Close()
	for c := range l.clients {
		c.Close()
	}
}
func (s *Store) drop(l *link) { s.mu.Lock(); defer s.mu.Unlock(); s.dropLocked(l) }
func (s *Store) allowedLocked(l *link) bool {
	if l == nil || s.broken || s.online[l.device.ID] != l {
		return false
	}
	if (l.until != 0 && time.Now().Unix() >= l.until) || s.db.Devices[l.device.ID].Epoch != l.device.Epoch {
		s.dropLocked(l)
		return false
	}
	return true
}
func (s *Store) claim(wire *transport, id, secret, key string) (*link, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return nil, 503
	}
	d, ok := s.db.Devices[id]
	if !ok || d.Disabled || d.Address != "" && s.ipRoutes != nil && !s.ipRoutes[d.Address] || !protocol.ValidID(id) || !protocol.ValidToken(secret) {
		return nil, 403
	}
	token, _, _ := strings.Cut(secret, ".")
	ix := d.find(d.Current)
	now := time.Now()
	if ix < 0 || token != d.Current || !live(d.Tokens[ix], now.Unix()) || !secure.Same(s.mac(id, secret), d.Tokens[ix].Verify) {
		return nil, 403
	}
	if d.Bound == "" {
		c, exists := s.candidates[id]
		if !exists || now.Sub(c.At) > 5*time.Minute {
			s.candidates[id] = approval{key, now}
		} else if !secure.Same(c.Key, key) {
			return nil, 409
		}
		return nil, 202
	}
	if !secure.Same(d.Bound, key) {
		return nil, 403
	}
	if s.allowedLocked(s.online[id]) || wire.link != nil {
		return nil, 409
	}
	host, _, _ := net.SplitHostPort(s.address(d))
	if s.allowedLocked(s.byName[host]) {
		return nil, 409
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &link{wire: wire, device: d, host: host, cancel: cancel, ctx: ctx, until: d.Tokens[ix].Until, since: now, offer: make(chan visitor), clients: map[net.Conn]struct{}{}}
	if wire.until != 0 && (l.until == 0 || wire.until < l.until) {
		l.until = wire.until
	}
	if l.until != 0 && l.until <= now.Unix() {
		cancel()
		return nil, 403
	}
	s.online[id] = l
	s.byName[host] = l
	wire.link = l
	if l.until != 0 {
		l.timer = time.AfterFunc(time.Until(time.Unix(l.until, 0)), func() { s.drop(l) })
	}
	return l, 200
}

func (s *Store) tunnel(w http.ResponseWriter, r *http.Request) {
	wire, _ := r.Context().Value(connKey{}).(*transport)
	if wire == nil || r.TLS == nil || !protocol.Strict(*r.TLS) || r.ProtoMajor != 2 || r.Method != "POST" || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case protocol.Control:
		if !wire.used.CompareAndSwap(false, true) {
			w.WriteHeader(409)
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(r.Header.Values("Authorization")) != 1 {
			w.WriteHeader(403)
			return
		}
		if expires := r.TLS.PeerCertificates[0].NotAfter.Unix(); wire.until == 0 || expires < wire.until {
			wire.until = expires
		}
		l, code := s.claim(wire, r.Header.Get("X-Client"), token, protocol.KeyID(r.TLS.PeerCertificates[0]))
		if l == nil {
			w.WriteHeader(code)
			return
		}
		defer s.drop(l)
		w.Header().Set("X-Device-Address", s.address(l.device))
		w.Header().Set("X-Device-Access", l.device.Access)
		w.WriteHeader(200)
		rc := http.NewResponseController(w)
		if rc.Flush() != nil {
			return
		}
		var b [1]byte
		timer := time.AfterFunc(protocol.Timeout, func() { s.drop(l) })
		defer timer.Stop()
		last := time.Time{}
		for {
			if _, e := io.ReadFull(r.Body, b[:]); e != nil || b[0] != 1 || time.Since(last) < time.Second {
				return
			}
			last = time.Now()
			timer.Reset(protocol.Timeout)
			if _, e := w.Write(b[:]); e != nil || rc.Flush() != nil {
				return
			}
		}
	case protocol.Channel:
		s.mu.Lock()
		l := wire.link
		valid := s.allowedLocked(l)
		s.mu.Unlock()
		if !valid {
			w.WriteHeader(403)
			return
		}
		n := l.streams.Add(1)
		defer l.streams.Add(-1)
		if n > protocol.MaxStreams+2 {
			w.WriteHeader(429)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-l.ctx.Done():
			return
		case v := <-l.offer:
			s.pipe(w, r, l, v)
		}
	default:
		w.WriteHeader(404)
	}
}

// dispatch transfers ownership on success. No relay-side dialing is possible.
// The in-flight map also holds queued visitors so revocation closes them all.
func (s *Store) dispatch(host string, v visitor) bool {
	s.mu.Lock()
	l := s.byName[host]
	if !s.allowedLocked(l) || len(l.clients) >= l.device.Streams {
		s.mu.Unlock()
		return false
	}
	l.clients[v.conn] = struct{}{}
	s.mu.Unlock()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case l.offer <- v:
		return true
	case <-timer.C:
	case <-l.ctx.Done():
	}
	s.mu.Lock()
	delete(l.clients, v.conn)
	s.mu.Unlock()
	return false
}

type pacedWriter struct {
	ctx   context.Context
	l     *link
	w     io.Writer
	flush func() error
	total *atomic.Uint64
}

// Reserve only a short slice of future bandwidth. A canceled stream
// cannot leave minutes of debt on the next request on a slow link.
func (p pacedWriter) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		if p.l.ctx.Err() != nil || p.ctx.Err() != nil {
			return total, net.ErrClosed
		}
		size := len(b)
		if limit := p.l.device.Rate; limit > 0 {
			size = min(size, max(128, limit*128))
			for {
				p.l.budgetMu.Lock()
				now := time.Now()
				delay := p.l.next.Sub(now)
				if delay <= 0 {
					p.l.next = now.Add(time.Duration(size) * time.Second / time.Duration(int64(limit)*1024))
					p.l.budgetMu.Unlock()
					break
				}
				p.l.budgetMu.Unlock()
				select {
				case <-time.After(delay):
				case <-p.ctx.Done():
					return total, net.ErrClosed
				case <-p.l.ctx.Done():
					return total, net.ErrClosed
				}
			}
		}
		n, e := p.w.Write(b[:size])
		p.total.Add(uint64(n))
		total += n
		if e == nil && n != size {
			e = io.ErrShortWrite
		}
		if e == nil && p.flush != nil {
			e = p.flush()
		}
		if e != nil {
			return total, e
		}
		b = b[n:]
	}
	return total, nil
}
func (s *Store) pipe(w http.ResponseWriter, r *http.Request, l *link, v visitor) {
	c := v.conn
	defer func() { c.Close(); s.mu.Lock(); delete(l.clients, c); s.mu.Unlock() }()
	if l.ctx.Err() != nil || r.Context().Err() != nil {
		return
	}
	l.flows.Add(1)
	defer l.flows.Add(-1)
	w.Header().Set("X-Client-IP", v.ip)
	w.WriteHeader(200)
	controller := http.NewResponseController(w)
	if controller.Flush() != nil {
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(r.Context(), func() { c.Close() })
	defer stop()
	// Only the handler goroutine writes the response. Closing the request
	// wakes the other pump, including when the NAS never sent a byte.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.Close()
		defer cancel()
		io.CopyBuffer(pacedWriter{ctx, l, c, nil, &l.tx}, r.Body, make([]byte, 16384))
	}()
	io.CopyBuffer(pacedWriter{ctx, l, w, controller.Flush, &l.rx}, struct{ io.Reader }{c}, make([]byte, 16384))
	cancel()
	c.Close()
	r.Body.Close()
	<-done
}
