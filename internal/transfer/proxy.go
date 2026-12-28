package transfer

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/AliceSync/go-nas/internal/netcfg"
)

var errProxy = errors.New("无法建立代理隧道，请检查代理地址、证书和 CONNECT 权限")

// Connect to an explicit administrator-approved HTTP(S) proxy. The CONNECT
// authority is already a validated, pinned public IP. TLS to the final
// server still authenticates the original hostname, never the proxy's.
func tunnel(raw string) (dialFunc, error) {
	clean, e := netcfg.Proxy(raw)
	if e != nil || clean == "" {
		return nil, netcfg.ErrProxy
	}
	p, _ := url.Parse(clean)
	return func(ctx context.Context, network, remote string) (net.Conn, error) {
		d := net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
		conn, e := d.DialContext(ctx, "tcp", p.Host)
		if e != nil {
			return nil, errProxy
		}
		underlying := conn
		stop := context.AfterFunc(ctx, func() { underlying.Close() })
		success := false
		defer func() {
			stop()
			if !success {
				underlying.Close()
			}
		}()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if p.Scheme == "https" {
			t := tls.Client(conn, &tls.Config{ServerName: p.Hostname(), MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
			if t.HandshakeContext(ctx) != nil {
				return nil, errProxy
			}
			conn = t
		}
		request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: remote}, Host: remote, Header: make(http.Header)}
		request.Header.Set("User-Agent", "Go-NAS")
		if request.Write(conn) != nil {
			return nil, errProxy
		}
		// Only a status line and bounded headers may precede the TLS tunnel.
		reader := bufio.NewReaderSize(conn, 8192)
		size := 0
		for {
			line, err := reader.ReadSlice('\n')
			if err != nil || len(line) < 2 || line[len(line)-2] != '\r' || size+len(line) > 32768 {
				return nil, errProxy
			}
			if size == 0 {
				if len(line) < 14 || string(line[:12]) != "HTTP/1.1 200" && string(line[:12]) != "HTTP/1.0 200" || line[12] != ' ' && line[12] != '\r' {
					return nil, errProxy
				}
			}
			size += len(line)
			if len(line) == 2 {
				break
			}
		}
		if reader.Buffered() != 0 || ctx.Err() != nil || conn.SetDeadline(time.Time{}) != nil {
			return nil, errProxy
		}
		success = true
		return conn, nil
	}, nil
}

func proxiedClient(proxy string) (*http.Client, error) {
	dial, err := tunnel(proxy)
	if err != nil {
		return nil, err
	}
	c := client()
	c.Transport.(*http.Transport).DialContext = checkedDial(net.DefaultResolver.LookupNetIP, dial)
	return c, nil
}
