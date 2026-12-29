package netcfg

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

const StubIP = "127.0.0.57"
const StubAddress = StubIP + ":53"

// Stub serves one immutable, validated network generation. A service restart
// discards all cached answers whenever trust, proxy or DNS settings change.
type Stub struct {
	profile Profile
	mu      sync.Mutex
	cache   map[string]record
	slots   chan struct{}
}
type record struct {
	reply    []byte
	created  time.Time
	lifetime uint32
	fields   []int
}

func NewStub(p Profile) (*Stub, error) {
	normalized, e := p.Normalized()
	if e != nil || normalized.DNS == "" {
		return nil, ErrDNS
	}
	return &Stub{profile: normalized, cache: map[string]record{}, slots: make(chan struct{}, 48)}, nil
}
func inspect(b []byte, now time.Time) (record, bool) {
	_, typ, pos, ok := question(b)
	if !ok || typ != dnsA && typ != dnsAAAA || b[2]&2 != 0 || b[3]&15 != 0 && b[3]&15 != 3 || len(b) > 4096 {
		return record{}, false
	}
	positive := order.Uint16(b[6:]) > 0 && b[3]&15 == 0
	max := uint32(300)
	if !positive {
		max = 30
	}
	rec := record{reply: append([]byte(nil), b...), created: now, lifetime: max}
	soa := false
	count := int(order.Uint16(b[6:])) + int(order.Uint16(b[8:])) + int(order.Uint16(b[10:]))
	for i := 0; i < count; i++ {
		_, start, ok := readName(b, pos)
		if !ok || start+10 > len(b) {
			return record{}, false
		}
		kind := order.Uint16(b[start:])
		pos = start + 10 + int(order.Uint16(b[start+8:]))
		if pos > len(b) {
			return record{}, false
		}
		if kind == 41 {
			continue
		} // EDNS OPT flags are not TTLs.
		ttl := order.Uint32(b[start+4:])
		if kind == 6 && pos >= start+30 {
			soa = true
			ttl = min(ttl, order.Uint32(b[pos-4:]))
		}
		rec.lifetime = min(ttl, rec.lifetime)
		rec.fields = append(rec.fields, start+4)
	}
	return rec, (positive || soa) && rec.lifetime > 0 && pos == len(b)
}
func (s *Stub) reply(ctx context.Context, q []byte) []byte {
	_, _, end, ok := question(q)
	if !ok || q[2]&128 != 0 || len(q) > 4096 {
		return nil
	}
	key := string(q[2:])
	now := time.Now()
	s.mu.Lock()
	rec, ok := s.cache[key]
	s.mu.Unlock()
	if ok && now.Before(rec.created.Add(time.Duration(rec.lifetime)*time.Second)) {
		out := append([]byte(nil), rec.reply...)
		copy(out[:2], q[:2])
		elapsed := uint32(now.Sub(rec.created) / time.Second)
		for _, field := range rec.fields {
			order.PutUint32(out[field:], order.Uint32(out[field:])-elapsed)
		}
		return out
	}
	b, e := s.profile.exchange(ctx, q)
	if e != nil {
		return shortReply(q, end, 2)
	}
	if rec, ok := inspect(b, time.Now()); ok {
		s.mu.Lock()
		if len(s.cache) >= 512 {
			for k := range s.cache {
				delete(s.cache, k)
				break
			}
		}
		s.cache[key] = rec
		s.mu.Unlock()
	}
	return b
}

func (s *Stub) Serve(ctx context.Context, udp net.PacketConn, tcp net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); udp.Close(); tcp.Close() }()
	errs := make(chan error, 2)
	go func() {
		buf := make([]byte, 4097)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				errs <- err
				return
			}
			if n > 4096 {
				continue
			}
			select {
			case s.slots <- struct{}{}:
				go func(q []byte) {
					defer func() { <-s.slots }()
					// Return ahead of the system resolver's six-second UDP retry.
					c, done := context.WithTimeout(ctx, 5500*time.Millisecond)
					defer done()
					b := s.reply(c, q)
					if len(b) == 0 {
						return
					}
					// Above the safe UDP payload bound request TCP retry. Clients
					// without an EDNS record may only receive 512-byte datagrams.
					limit := 512
					_, _, end, _ := question(q)
					if order.Uint16(q[10:]) == 1 && len(q) >= end+11 && q[end] == 0 && order.Uint16(q[end+1:]) == 41 {
						limit = min(1232, max(512, int(order.Uint16(q[end+3:]))))
					}
					if len(b) > limit {
						b = shortReply(q, end, 0)
						b[2] |= 2
					}
					udp.WriteTo(b, addr)
				}(append([]byte(nil), buf[:n]...))
			default:
			}
		}
	}()
	go func() {
		for {
			conn, e := tcp.Accept()
			if e != nil {
				errs <- e
				return
			}
			select {
			case s.slots <- struct{}{}:
				go func() {
					defer func() { <-s.slots }()
					defer conn.Close()
					c, done := context.WithTimeout(ctx, 14*time.Second)
					defer done()
					conn.SetDeadline(time.Now().Add(14 * time.Second))
					q, e := readFrame(conn, 4096)
					if e != nil {
						return
					}
					b := s.reply(c, q)
					if len(b) > 0 {
						conn.Write(append(order.AppendUint16(nil, uint16(len(b))), b...))
					}
				}()
			default:
				conn.Close()
			}
		}
	}()
	err := <-errs
	if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
