package netcfg

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	dnsA     = 1
	dnsCNAME = 5
	dnsAAAA  = 28
	maxDNS   = 65535
)

var order = binary.BigEndian

// Only accept a normal single question. Forwards preserve the original wire
// format and ID. Pointer traversal in answers is strictly bounded.
func readName(msg []byte, off int) (string, int, bool) {
	var parts []string
	next, sz := 0, 0
	for steps := 0; steps < 140 && off >= 0 && off < len(msg); steps++ {
		n := int(msg[off])
		off++
		if n == 0 {
			if next == 0 {
				next = off
			}
			return strings.ToLower(strings.Join(parts, ".")), next, true
		}
		if n&0xc0 == 0xc0 && off < len(msg) {
			to := (n&63)<<8 | int(msg[off])
			if to < 12 || to >= off-1 {
				return "", 0, false
			}
			if next == 0 {
				next = off + 1
			}
			off = to
			continue
		}
		sz += 1 + n
		if n > 63 || off+n > len(msg) || sz > 254 {
			return "", 0, false
		}
		for _, ch := range msg[off : off+n] {
			if ch < 33 || ch > 126 || ch == '.' {
				return "", 0, false
			}
		}
		parts = append(parts, string(msg[off:off+n]))
		off += n
	}
	return "", 0, false
}
func question(m []byte) (string, uint16, int, bool) {
	if len(m) < 17 || len(m) > maxDNS || order.Uint16(m[4:]) != 1 || m[2]&0x78 != 0 {
		return "", 0, 0, false
	}
	name, end, ok := readName(m, 12)
	if !ok || end+4 > len(m) || order.Uint16(m[end+2:]) != 1 {
		return "", 0, 0, false
	}
	return name, order.Uint16(m[end:]), end + 4, true
}
func makeQuery(host string, typ uint16) []byte {
	b := make([]byte, 12)
	rand.Read(b[:2])
	b[2] = 1
	b[5] = 1
	for _, label := range strings.Split(host, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0, byte(typ>>8), byte(typ), 0, 1)
}
func shortReply(q []byte, end int, rcode byte) []byte {
	b := append([]byte(nil), q[:end]...)
	b[2] = 0x80 | q[2]&1
	b[3] = 0x80 | rcode
	clear(b[6:12])
	return b
}
func sameReply(q, b []byte) bool {
	n, t, _, ok := question(q)
	v, u, _, got := question(b)
	return ok && got && n == v && u == t && b[2]&128 != 0 && bytes.Equal(q[:2], b[:2])
}
func staticReply(q []byte, end int, typ uint16, ips []string) []byte {
	b := shortReply(q, end, 0)
	for _, s := range ips {
		a, e := netip.ParseAddr(s)
		if e != nil || !(typ == dnsA && a.Is4() || typ == dnsAAAA && a.Is6()) {
			continue
		}
		b[7]++
		b = append(b, 0xc0, 12, 0, byte(typ), 0, 1, 0, 0, 0, 60, 0, byte(a.BitLen()/8))
		b = append(b, a.AsSlice()...)
	}
	return b
}

func (p Profile) exchange(ctx context.Context, q []byte) ([]byte, error) {
	host, typ, end, ok := question(q)
	if !ok || q[2]&128 != 0 || len(q) > 4096 || order.Uint32(q[6:]) != 0 {
		return nil, ErrDNS
	}
	if hosts := p.Hosts[host]; len(hosts) > 0 {
		return staticReply(q, end, typ, hosts), nil
	}
	for i, server := range p.Resolvers {
		if ctx.Err() != nil {
			return nil, ErrDNS
		}
		endpoint, e := url.Parse(server)
		if e != nil {
			continue
		}
		// Leave time for every configured upstream when one silently drops
		// packets. Preserve order and never change the selected protocol.
		budget := 5 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(deadline)/time.Duration(len(p.Resolvers)-i))
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		var response []byte
		switch endpoint.Scheme {
		case "https":
			if p.DNS == "doh" {
				response, e = p.doh(attempt, endpoint, q)
			}
		case "tcp", "udp":
			if p.DNS == "manual" {
				response, e = wire(attempt, endpoint.Scheme, endpoint.Host, q)
				if e == nil && sameReply(q, response) && response[2]&2 != 0 && endpoint.Scheme == "udp" {
					response, e = wire(attempt, "tcp", endpoint.Host, q)
				}
			}
		}
		cancel()
		if e == nil && sameReply(q, response) && response[2]&2 == 0 && (response[3]&15 == 0 || response[3]&15 == 3) {
			return response, nil
		}
	}
	return nil, ErrDNS
}

func wire(ctx context.Context, network, server string, q []byte) ([]byte, error) {
	c, err := dialer.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if limit, ok := ctx.Deadline(); ok {
		c.SetDeadline(limit)
	}
	if network == "tcp" {
		if _, err = c.Write(append(order.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return nil, err
		}
		return readFrame(c, maxDNS)
	}
	if _, err = c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, maxDNS)
	n, err := c.Read(b)
	return b[:n], err
}
func readFrame(c io.Reader, max int) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	n := int(order.Uint16(size[:]))
	if n < 12 || n > max {
		return nil, ErrDNS
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(c, buf)
	return buf, err
}
func (p Profile) doh(ctx context.Context, u *url.URL, q []byte) ([]byte, error) {
	if !p.bootstrap(u.Hostname()) {
		return nil, ErrDNS
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			resolver := p.For(DoH)
			return resolver.Dial(ctx, addr, resolver.Proxy != "", false)
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.trust}, DisableCompression: true,
		MaxResponseHeaderBytes: 16384, DisableKeepAlives: true,
	}
	req, e := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(q))
	if e != nil {
		return nil, ErrDNS
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	resp, e := tr.RoundTrip(req) // No redirects, cookies, or environment proxies.
	if e != nil {
		return nil, ErrDNS
	}
	defer resp.Body.Close()
	mt, _, e := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if e != nil || mt != "application/dns-message" || resp.StatusCode != 200 || resp.ContentLength > maxDNS {
		return nil, ErrDNS
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDNS+1))
	if len(b) > maxDNS {
		return nil, ErrDNS
	}
	return b, err
}

// parseAnswers ignores additional records, follows only CNAMEs reachable
// from the question, and never treats an unrelated RR as a dial target.
func parseAnswers(b []byte) (ips []netip.Addr, alias string, err error) {
	host, typ, pos, ok := question(b)
	if !ok {
		return nil, "", ErrDNS
	}
	if b[3]&15 == 3 {
		return nil, "", nil
	}
	addr := map[string][]netip.Addr{}
	cn := map[string]string{}
	for n := int(order.Uint16(b[6:])); n > 0; n-- {
		name, start, ok := readName(b, pos)
		if !ok || start+10 > len(b) {
			return nil, "", ErrDNS
		}
		kind := order.Uint16(b[start:])
		size := int(order.Uint16(b[start+8:]))
		pos = start + 10 + size
		if pos > len(b) || order.Uint16(b[start+2:]) != 1 {
			return nil, "", ErrDNS
		}
		if kind == dnsCNAME {
			dst, end, valid := readName(b, start+10)
			if !valid || end != pos || !Name(dst) {
				return nil, "", ErrDNS
			}
			cn[name] = dst
		} else if kind == typ {
			v, ok := netip.AddrFromSlice(b[start+10 : pos])
			if !ok || v.Is4() != (kind == dnsA) {
				return nil, "", ErrDNS
			}
			addr[name] = append(addr[name], v.Unmap())
		}
	}
	key := host
	for i := 0; i < 16; i++ {
		if cn[key] == "" {
			if len(addr[key]) != 0 {
				return addr[key], "", nil
			}
			if key != host {
				return nil, key, nil
			}
			return nil, "", nil
		}
		key = cn[key]
	}
	return nil, "", ErrDNS
}
func (p Profile) resolve(ctx context.Context, host string, typ uint16) ([]netip.Addr, error) {
	for i := 0; i < 8; i++ {
		b, e := p.exchange(ctx, makeQuery(host, typ))
		if e != nil {
			return nil, e
		}
		ips, alias, e := parseAnswers(b)
		if e != nil || alias == "" {
			return ips, e
		}
		host = alias
	}
	return nil, ErrDNS
}
func (p Profile) lookupWire(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if network == "ip4" {
		return p.resolve(ctx, host, dnsA)
	}
	if network == "ip6" {
		return p.resolve(ctx, host, dnsAAAA)
	}
	var v4, v6 []netip.Addr
	var e4, e6 error
	done := make(chan struct{})
	go func() { defer close(done); v6, e6 = p.resolve(ctx, host, dnsAAAA) }()
	v4, e4 = p.resolve(ctx, host, dnsA)
	<-done
	if e4 != nil && e6 != nil {
		return nil, errors.Join(e4, e6)
	}
	if len(v4)+len(v6) == 0 {
		return nil, ErrDNS
	}
	return append(v4, v6...), nil
}

// LocalAnswer answers an A/AAAA request using only the supplied resolver.
// The untrusted wire message is never forwarded to another server.
func LocalAnswer(q []byte, lookup func(string) ([]string, error)) []byte {
	name, typ, end, ok := question(q)
	if !ok || q[2]&128 != 0 || len(q) > 4096 || order.Uint32(q[6:]) != 0 || end > 280 || !Name(name) {
		return nil
	}
	if typ != dnsA && typ != dnsAAAA {
		return shortReply(q, end, 4)
	}
	ips, e := lookup(name)
	if e != nil {
		return shortReply(q, end, 2)
	}
	out := staticReply(q, end, typ, ips[:min(8, len(ips))])
	if len(out) > 512 {
		return shortReply(q, end, 2)
	}
	return out
}
