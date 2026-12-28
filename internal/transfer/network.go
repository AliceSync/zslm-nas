// Package transfer runs bounded, hash-verified downloads. No proxy from the
// environment is consulted, and DNS validation and dialing are inseparable.
package transfer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var blocked = []netip.Prefix{}

func init() {
	for _, block := range strings.Fields(`
 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24
 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24
 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 168.63.129.16/32
 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20
 `) {
		blocked = append(blocked, netip.MustParsePrefix(block))
	}
}

var global6 = netip.MustParsePrefix("2000::/3")

func public(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !global6.Contains(ip) {
		return false
	}
	for _, prefix := range blocked {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var domain = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
var errDNS = errors.New("无法解析公网域名，请检查 NAS 的 DNS。使用代理时也需本机验证目标地址")
var errTLS = errors.New("HTTPS 证书验证失败，请检查站点证书和 NAS 系统时间")
var errURL = errors.New("仅接受公网 HTTPS 地址，不允许凭据、跳转、特殊域名或非 443 端口")

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 4096 || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.Port() != "" && u.Port() != "443" || strings.HasSuffix(u.Host, ":") {
		return nil, errURL
	}
	host := strings.ToLower(u.Hostname())
	if ip, e := netip.ParseAddr(host); e == nil {
		if !public(ip) {
			return nil, errURL
		}
		return u, nil
	}
	if !domain.MatchString(host) || !strings.Contains(host, ".") || len(host) > 253 {
		return nil, errURL
	}
	for _, part := range strings.Split(host, ".") {
		if part == "" || len(part) > 63 || part[0] == '-' || strings.HasSuffix(part, "-") {
			return nil, errURL
		}
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".arpa", ".onion", ".lan", ".home", ".test", ".invalid"} {
		if strings.HasSuffix(host, suffix) {
			return nil, errURL
		}
	}
	return u, nil
}

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)
type dialFunc func(context.Context, string, string) (net.Conn, error)

func checkedDial(lookup lookupFunc, dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port != "443" {
			return nil, errURL
		}
		var ips []netip.Addr
		if ip, e := netip.ParseAddr(host); e == nil {
			ips = []netip.Addr{ip}
		} else {
			ips, err = lookup(ctx, "ip", host+".")
			if err != nil || len(ips) == 0 {
				return nil, errDNS
			}
		}
		local, e := net.InterfaceAddrs()
		if e != nil {
			return nil, errURL
		}
		for _, ip := range ips {
			if !public(ip) {
				return nil, errURL
			}
			for _, a := range local {
				if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().Unmap() == ip.Unmap() {
					return nil, errURL
				}
			}
		}
		// Never pass an unvalidated hostname to net.Dial, even on fallback.
		for _, ip := range ips {
			// Use the same normalized address that passed policy. In
			// particular, a resolver's mapped A record must use the
			// IPv4 CONNECT authority, even on an IPv4-only proxy.
			conn, e := dial(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), "443"))
			if e == nil {
				return conn, nil
			}
			err = e
		}
		return nil, err
	}
}

// Never include raw network errors in history. url.Error contains the full
// original URL and can expose bearer tokens embedded in paths or queries.
func connectionError(e error) error {
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.Is(e, errProxy):
		return errProxy
	case errors.Is(e, errDNS):
		return errDNS
	case errors.Is(e, errURL):
		return errURL
	case errors.As(e, &cert):
		return errTLS
	case errors.As(e, &timeout) && timeout.Timeout():
		return errors.New("连接超时，请检查公网 443 端口与代理设置")
	default:
		return errors.New("HTTPS 连接失败，请检查目标站点与网络策略")
	}
}

func client() *http.Client {
	dialer := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         checkedDial(net.DefaultResolver.LookupNetIP, dialer.DialContext),
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
			DisableCompression: true, MaxIdleConnsPerHost: MaxThreads, MaxIdleConns: 2 * MaxThreads, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       12 * time.Hour,
	}
}
