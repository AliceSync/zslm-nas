// Package netcfg validates the subset of proxy URLs shared by APT, processes
// and the download service. A value is never interpreted as a command.
package netcfg

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var label = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
var ErrProxy = errors.New("代理地址须为 http、https 或 socks5 的 主机:端口，不能含凭据、路径或参数")

// Proxy returns a canonical URL. The empty string selects a direct connection.
// Proxy endpoints may be private LAN addresses chosen by the administrator.
func Proxy(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, e := url.Parse(raw)
	if e != nil || len(raw) > 310 || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || strings.ContainsAny(raw, "#%@\t \n\r") {
		return "", ErrProxy
	}
	host, port, err := net.SplitHostPort(u.Host)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || host == "" || len(host) > 253 {
		return "", ErrProxy
	}
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.Zone() != "" || a.String() == "255.255.255.255" {
			return "", ErrProxy
		}
		host = a.String()
	} else {
		if strings.Trim(host, ".0123456789") == "" {
			return "", ErrProxy
		}
		for _, part := range strings.Split(host, ".") {
			if !label.MatchString(part) {
				return "", ErrProxy
			}
		}
		host = strings.ToLower(host)
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port), nil
}
