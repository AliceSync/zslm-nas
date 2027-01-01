package netcfg

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// connect negotiates only the proxy protocol selected by the administrator.
// Raw errors never cross the boundary: upstreams may reflect credentials.
func (p Profile) connect(ctx context.Context, target string) (net.Conn, error) {
	proxy, e := url.Parse(p.Proxy)
	if e != nil || proxy.Host == "" || proxy.User != nil {
		return nil, ErrProxy
	}
	addresses, e := p.Lookup(ctx, "ip", proxy.Hostname())
	if e != nil {
		return nil, ErrDNS
	}
	for _, a := range addresses {
		if !ValidIP(a) || a.Unmap().String() == StubIP && (proxy.Port() == "871" || proxy.Port() == "872") {
			continue
		}
		raw, e := dialer.DialContext(ctx, "tcp", net.JoinHostPort(a.Unmap().String(), proxy.Port()))
		if e != nil {
			continue
		}
		c := raw
		stop := context.AfterFunc(ctx, func() { raw.Close() })
		raw.SetDeadline(time.Now().Add(15 * time.Second))
		ok := false
		switch proxy.Scheme {
		case "socks5":
			ok = p.socks(c, target)
		case "http", "https":
			if proxy.Scheme == "https" {
				tc := tls.Client(c, &tls.Config{RootCAs: p.trust, ServerName: proxy.Hostname(), MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
				if tc.HandshakeContext(ctx) != nil {
					break
				}
				c = tc
			}
			ok = p.httpConnect(c, target)
		}
		if stop() && ok && ctx.Err() == nil && c.SetDeadline(time.Time{}) == nil {
			return c, nil
		}
		raw.Close()
	}
	return nil, ErrConnect
}

func (p Profile) httpConnect(c net.Conn, target string) bool {
	req := http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Opaque: target}, Header: make(http.Header)}
	req.Header.Set("User-Agent", "ZSLM-NAS")
	if p.User != "" {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p.User+":"+p.Password)))
	}
	if req.Write(c) != nil {
		return false
	}
	// CONNECT is sent before any application secrets. Bound response headers
	// and refuse unsolicited bytes from the proxy.
	rd := bufio.NewReaderSize(c, 8192)
	for n := 0; n < 32768; {
		line, err := rd.ReadSlice('\n')
		if err != nil || len(line) < 2 || line[len(line)-2] != '\r' || n+len(line) > 32768 {
			return false
		}
		if n == 0 && (len(line) < 14 || string(line[:12]) != "HTTP/1.1 200" && string(line[:12]) != "HTTP/1.0 200" || line[12] != ' ' && line[12] != '\r') {
			return false
		}
		n += len(line)
		if len(line) == 2 {
			return rd.Buffered() == 0
		}
	}
	return false
}

func (p Profile) socks(c net.Conn, target string) bool {
	method := byte(0)
	if p.User != "" {
		method = 2
	}
	exchange := func(send []byte, version, status byte) bool {
		var reply [2]byte
		if _, err := c.Write(send); err != nil {
			return false
		}
		_, err := io.ReadFull(c, reply[:])
		return err == nil && reply[0] == version && reply[1] == status
	}
	if !exchange([]byte{5, 1, method}, 5, method) {
		return false
	}
	if method == 2 {
		if len(p.User) > 255 || len(p.Password) > 255 {
			return false
		}
		auth := append([]byte{1, byte(len(p.User))}, []byte(p.User)...)
		auth = append(auth, byte(len(p.Password)))
		auth = append(auth, p.Password...)
		if !exchange(auth, 1, 0) {
			return false
		}
	}
	h, port, e := net.SplitHostPort(target)
	if e != nil || !Port(port) {
		return false
	}
	req := []byte{5, 1, 0}
	if a, e := netip.ParseAddr(h); e == nil {
		a = a.Unmap()
		typ := byte(1)
		if a.Is6() {
			typ = 4
		}
		req = append(req, typ)
		req = append(req, a.AsSlice()...)
	} else {
		if !Name(h) {
			return false
		}
		req = append(req, 3, byte(len(h)))
		req = append(req, h...)
	}
	n, _ := strconv.Atoi(port)
	if !exchange(binary.BigEndian.AppendUint16(req, uint16(n)), 5, 0) {
		return false
	}
	var header [2]byte
	if _, e := io.ReadFull(c, header[:]); e != nil || header[0] != 0 {
		return false
	}
	size := 0
	switch header[1] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, e := io.ReadFull(c, header[:1]); e != nil || header[0] == 0 {
			return false
		}
		size = int(header[0])
	default:
		return false
	}
	_, e = io.CopyN(io.Discard, c, int64(size+2))
	return e == nil
}
