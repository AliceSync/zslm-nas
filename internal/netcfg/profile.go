package netcfg

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Profile is never emitted directly in an API response. Passwords travel only
// across local credential-checked IPC and are never embedded in URLs.
type Profile struct {
	Routes         map[string]Route    `json:"routes,omitempty"`
	trust          *x509.CertPool      // optional private roots for isolated resolver tests
	DNS            string              `json:"dns,omitempty"`
	Resolvers      []string            `json:"resolvers,omitempty"`
	Hosts          map[string][]string `json:"hosts,omitempty"`
	Proxy          string              `json:"proxy,omitempty"`
	User           string              `json:"user,omitempty"`
	Password       string              `json:"password,omitempty"`
	Required       bool                `json:"required,omitempty"`
	DoHProxy       bool                `json:"dohProxy,omitempty"`
	CloudDirect    bool                `json:"cloudDirect,omitempty"`
	CloudProxyDNS  bool                `json:"cloudProxyDNS,omitempty"`
	GitHubProxyDNS bool                `json:"githubProxyDNS,omitempty"`
	APTDirect      bool                `json:"aptDirect,omitempty"`
	Bypass         []string            `json:"bypass,omitempty"`
}

var ErrDNS = errors.New("DNS 服务不可用或结果未通过检查")
var ErrConnect = errors.New("代理连接、认证或目标地址检查失败")
var ErrPolicy = errors.New("当前网络策略禁止该连接")

// Name is an ASCII host name, never a URL, wildcard, zone or shorthand IP.
func Name(h string) bool {
	if len(h) == 0 || len(h) > 253 || strings.Trim(h, "0123456789.") == "" {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}
func ValidIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.Zone() == "" && !a.IsMulticast() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && a.String() != "255.255.255.255"
}
func Host(h string) bool {
	if a, e := netip.ParseAddr(h); e == nil {
		return ValidIP(a)
	}
	return Name(h)
}
func Port(s string) bool {
	n, e := strconv.Atoi(s)
	return e == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s
}
func (p Profile) Normalized() (Profile, error) {
	var err error
	if p.Proxy, err = Proxy(p.Proxy); err != nil {
		return p, err
	}
	if err := p.ValidateLocal(); err != nil {
		return p, err
	}
	if err := p.normalizeRoutes(); err != nil {
		return p, err
	}
	if !validSecret(p.User, p.Password) {
		return p, errors.New("代理凭据不完整或包含无效字符")
	}
	if p.Proxy == "" && (p.User != "" || p.Required || len(p.Bypass) > 0) {
		return p, errors.New("请先配置系统代理")
	}
	if p.CloudProxyDNS && p.route(Relay).Proxy == "" || p.GitHubProxyDNS && p.route(Release).Proxy == "" && p.route(Catalog).Proxy == "" && p.route(Addons).Proxy == "" {
		return p, errors.New("代理端解析需要对应服务使用代理")
	}
	if p.DNS == "doh" {
		if p.DoHProxy && p.route(DoH).Proxy == "" {
			return p, errors.New("DoH 没有可用的代理")
		}
		p.DoHProxy = p.route(DoH).Proxy != ""
	}
	if p.Required && (p.CloudDirect || p.APTDirect || p.DNS == "manual" || p.DNS == "doh" && !p.DoHProxy) {
		return p, errors.New("强制代理与直连、明文手动 DNS 或直连 DoH 设置冲突")
	}
	if p.CloudProxyDNS && (p.CloudDirect || p.DNS != "system" && p.DNS != "") {
		return p, errors.New("仅跟随系统 DNS 时可让代理解析中继域名")
	}
	if p.GitHubProxyDNS && p.DNS != "system" && p.DNS != "" {
		return p, errors.New("仅跟随系统 DNS 时可让代理解析 GitHub 发行域名")
	}
	if p.DoHProxy && p.DNS != "doh" {
		return p, errors.New("请先启用 DoH")
	}
	if len(p.Hosts) > 128 || len(p.Bypass) > 64 {
		return p, errors.New("域名映射最多 128 项，直连例外最多 64 项")
	}
	norm := map[string][]string{}
	for name, values := range p.Hosts {
		name = strings.ToLower(name)
		if !Name(name) || name == "localhost" || strings.HasSuffix(name, ".localhost") || norm[name] != nil || len(values) < 1 || len(values) > 8 {
			return p, errors.New("域名映射名称无效、重复或没有地址")
		}
		for _, value := range values {
			a, e := netip.ParseAddr(value)
			if e != nil || !ValidIP(a) {
				return p, errors.New("映射地址应为有效的 IPv4 或 IPv6")
			}
			if !slices.Contains(norm[name], a.Unmap().String()) {
				norm[name] = append(norm[name], a.Unmap().String())
			}
		}
	}
	p.Hosts = norm
	p.Bypass = slices.Clone(p.Bypass)
	for i, name := range p.Bypass {
		if prefix, err := netip.ParsePrefix(name); err == nil && prefix == prefix.Masked() && prefix.Bits() > 0 && !prefix.Addr().Is4In6() {
			continue
		}
		if !Host(name) {
			return p, errors.New("直连例外仅接受精确域名、IP 或网络前缀")
		}
		p.Bypass[i] = strings.ToLower(name)
	}
	if p.DNS == "system" {
		p.DNS = ""
	}
	if p.DNS == "" {
		if len(p.Resolvers) > 0 {
			return p, errors.New("跟随系统时请清空手动解析地址")
		}
		return p, nil
	}
	if (p.DNS != "manual" && p.DNS != "doh") || len(p.Resolvers) == 0 || len(p.Resolvers) > 4 {
		return p, errors.New("请设置 1 至 4 个同类型 DNS 服务")
	}
	if p.DNS == "doh" {
		if err = p.checkDoH(); err != nil {
			return p, err
		}
	}
	p.Resolvers = slices.Clone(p.Resolvers)
	for i, v := range p.Resolvers {
		if p.DNS == "manual" && !strings.Contains(v, "://") {
			if a, e := netip.ParseAddr(v); e == nil {
				v = net.JoinHostPort(a.String(), "53")
			}
			v = "udp://" + v
		}
		u, e := url.Parse(v)
		if e != nil || len(v) > 768 || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.Opaque != "" || strings.ContainsAny(v, "#%@\\ \n\r\t") || !Host(u.Hostname()) || strings.HasSuffix(u.Host, ":") || u.Port() != "" && !Port(u.Port()) {
			return p, errors.New("DNS 地址格式不正确，不允许凭据、查询参数或片段")
		}
		if p.DNS == "doh" {
			if u.Scheme != "https" || u.Path == "" {
				return p, errors.New("DoH 须使用 https://域名/路径")
			}
			if !p.bootstrap(u.Hostname()) {
				return p, errors.New("请为 DoH 域名填写引导 IP 映射，避免 DNS 循环")
			}
		} else {
			a, e := netip.ParseAddr(u.Hostname())
			if e != nil || u.Scheme != "udp" && u.Scheme != "tcp" || u.Path != "" {
				return p, errors.New("DNS 格式为 IP、udp://IP:端口 或 tcp://IP:端口")
			}
			port := u.Port()
			if port == "" {
				port = "53"
			}
			if a.Unmap().IsLoopback() && port == "53" {
				return p, errors.New("上游 DNS 不能指向本机 53 端口")
			}
			u.Host = net.JoinHostPort(a.Unmap().String(), port)
		}
		p.Resolvers[i] = u.String()
	}
	return p, nil
}
func (p Profile) bootstrap(host string) bool {
	_, e := netip.ParseAddr(host)
	return e == nil || len(p.Hosts[strings.ToLower(host)]) > 0
}

func (p Profile) bypass(host string) bool {
	addr, _ := netip.ParseAddr(host)
	for _, entry := range p.Bypass {
		if strings.EqualFold(host, entry) {
			return true
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil && addr.IsValid() && prefix.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func (p Profile) Lookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if a, e := netip.ParseAddr(host); e == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	if !Name(host) {
		return nil, ErrDNS
	}
	if records := p.Hosts[host]; len(records) > 0 {
		var out []netip.Addr
		for _, v := range records {
			a, e := netip.ParseAddr(v)
			if e != nil {
				return nil, ErrDNS
			}
			if network == "ip" || network == "ip4" && a.Is4() || network == "ip6" && a.Is6() {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return nil, ErrDNS
		}
		return out, nil
	}
	if p.DNS != "" && p.DNS != "system" {
		return p.lookupWire(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host+".")
}

var dialer = net.Dialer{Timeout: 10 * time.Second, KeepAlive: 25 * time.Second}

// Dial resolves before connecting. Proxy-side resolution is opt-in for the
// single configured relay only. A fixed mapping always wins.
func (p Profile) Dial(ctx context.Context, address string, viaProxy, proxyDNS bool) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil || !Host(host) || !Port(port) {
		return nil, ErrPolicy
	}
	if viaProxy && p.Proxy == "" {
		return nil, ErrProxy
	}
	if !viaProxy && p.Required && !p.bypass(host) {
		return nil, ErrPolicy
	}
	if viaProxy && proxyDNS && !p.bootstrap(host) && p.DNS == "" {
		return p.connect(ctx, address)
	}
	ips, e := p.Lookup(ctx, "ip", host)
	if e != nil || len(ips) == 0 {
		return nil, ErrDNS
	}
	var last error = ErrDNS
	for _, a := range ips {
		if !ValidIP(a) {
			continue
		}
		target := net.JoinHostPort(a.Unmap().String(), port)
		var c net.Conn
		if viaProxy {
			c, last = p.connect(ctx, target)
		} else {
			c, last = dialer.DialContext(ctx, "tcp", target)
		}
		if last == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, last
}
func (p Profile) CloudDial(ctx context.Context, address string) (net.Conn, error) {
	p = p.For(Relay)
	h, _, _ := net.SplitHostPort(address)
	return p.Dial(ctx, address, p.Proxy != "" && !p.CloudDirect && !p.bypass(h), p.CloudProxyDNS)
}

// DialVerified receives only a numeric address already checked by the caller.
// A distinct proxy is resolved with the system DNS policy, including the
// original authenticated upstream used to bootstrap DoH.
func (p Profile) DialVerified(ctx context.Context, target, proxy string) (net.Conn, error) {
	a, e := netip.ParseAddrPort(target)
	if e != nil || !Public(a.Addr()) || a.Port() != 443 {
		return nil, ErrPolicy
	}
	if proxy == "" {
		if p.Required {
			return nil, ErrPolicy
		}
		return dialer.DialContext(ctx, "tcp", target)
	}
	if p.Proxy == proxy {
		return p.connect(ctx, target)
	}
	u, e := url.Parse(proxy)
	if e != nil || !Host(u.Hostname()) {
		return nil, ErrProxy
	}
	ips, e := p.Lookup(ctx, "ip", u.Hostname())
	if e != nil {
		return nil, e
	}
	alt := Profile{Proxy: proxy, Hosts: map[string][]string{}}
	for _, ip := range ips {
		alt.Hosts[u.Hostname()] = append(alt.Hosts[u.Hostname()], ip.String())
	}
	return alt.connect(ctx, target)
}

// DialRelease is reserved for fixed HTTPS release endpoints. A proxy may
// resolve only these named hosts when explicitly opted in. Explicit DNS,
// host overrides and bypass rules still take precedence. No direct retry.
func (p Profile) DialRelease(ctx context.Context, address string) (net.Conn, error) {
	switch address {
	case "api.github.com:443", "github.com:443", "raw.githubusercontent.com:443", "release-assets.githubusercontent.com:443", "objects.githubusercontent.com:443":
	default:
		return nil, ErrPolicy
	}
	h, _, _ := net.SplitHostPort(address)
	if p.GitHubProxyDNS && p.Proxy != "" && !p.bypass(h) && !p.bootstrap(h) && (p.DNS == "" || p.DNS == "system") {
		return p.connect(ctx, address)
	}
	return p.DialService(ctx, address, false)
}

// DialService resolves once through the NAS DNS profile, then gives a numeric
// target to the dialer or proxy. A failed proxy is never retried directly.
// Ordinary users cannot use SMTP or push tests to reach a LAN or metadata IP.
func (p Profile) DialService(ctx context.Context, address string, allowLAN bool) (net.Conn, error) {
	return p.DialChecked(ctx, address, func(a netip.Addr) bool { return Public(a) || allowLAN && a.IsPrivate() })
}

// DialChecked resolves once and applies the caller's policy to the entire set
// before dialing a numeric endpoint, including over authenticated proxies.
func (p Profile) DialChecked(ctx context.Context, address string, allow func(netip.Addr) bool) (net.Conn, error) {
	return p.dialPinned(ctx, address, allow, netip.Addr{})
}
func (p Profile) dialPinned(ctx context.Context, address string, allow func(netip.Addr) bool, selected netip.Addr) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil || !Host(host) || !Port(port) {
		return nil, ErrPolicy
	}
	viaProxy := p.Proxy != "" && !p.bypass(host)
	if !viaProxy && p.Required && !p.bypass(host) {
		return nil, ErrPolicy
	}
	ips, e := p.Lookup(ctx, "ip", host)
	if e != nil || len(ips) == 0 {
		return nil, ErrDNS
	}
	for _, a := range ips {
		a = a.Unmap()
		if !ValidIP(a) || (allow == nil || !allow(a)) {
			return nil, ErrPolicy
		}
	}
	for _, a := range ips {
		if selected.IsValid() && selected != a.Unmap() {
			continue
		}
		target := net.JoinHostPort(a.Unmap().String(), port)
		var c net.Conn
		if viaProxy {
			c, e = p.connect(ctx, target)
		} else {
			c, e = dialer.DialContext(ctx, "tcp", target)
		}
		if e == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, ErrConnect
}
