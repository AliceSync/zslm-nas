package netcfg

import (
	"errors"
	"net/url"
	"strings"
	"unicode"
)

// Built-in clients are a closed set. Installed software never gets a copy
// of this policy. A custom proxy owns its credentials even if it shares an
// endpoint with another service.
const (
	APT          = "apt"
	Docker       = "docker"
	Release      = "release"
	Catalog      = "catalog"
	Addons       = "addons"
	Relay        = "relay"
	Mail         = "smtp"
	Push         = "push"
	DoH          = "doh"
	APTAddress   = StubIP + ":872"
	APTBrokerURL = "http://" + APTAddress
)

type Route struct {
	Mode     string `json:"mode"`
	Proxy    string `json:"proxy,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
}

func validSecret(user, password string) bool {
	return (user == "") == (password == "") && len(user) <= 255 && len(password) <= 255 && !strings.Contains(user, ":") && strings.IndexFunc(password+user, unicode.IsControl) < 0
}

func (p *Profile) normalizeRoutes() error {
	var clean map[string]Route
	for id, r := range p.Routes {
		switch id {
		case APT, Docker, Release, Catalog, Addons, Relay, Mail, Push, DoH:
		default:
			return errors.New("未知的内置服务代理")
		}
		if r.Mode == "inherit" && r.Proxy == "" && r.User == "" && r.Password == "" {
			continue
		}
		switch r.Mode {
		case "direct":
			if p.Required || r.User != "" || r.Password != "" || r.Proxy != "" {
				return errors.New("直连与强制代理或残留代理凭据冲突")
			}
		case "custom":
			var e error
			r.Proxy, e = Proxy(r.Proxy)
			if e != nil || r.Proxy == "" || !validSecret(r.User, r.Password) {
				return errors.New("专用代理地址或凭据无效")
			}
			if err := (Profile{Proxy: r.Proxy, Hosts: p.Hosts}).ValidateLocal(); err != nil {
				return err
			}
		default:
			return errors.New("无效的服务代理模式")
		}
		if clean == nil {
			clean = map[string]Route{}
		}
		clean[id] = r
	}
	p.Routes = clean
	if p.CloudDirect && clean[Relay].Mode != "" || p.APTDirect && clean[APT].Mode != "" {
		return errors.New("同一服务不能重复定义代理")
	}
	return nil
}

func (p Profile) route(service string) Route {
	if r, ok := p.Routes[service]; ok {
		return r
	}
	if service == APT && p.APTDirect || service == Relay && p.CloudDirect || p.Proxy == "" {
		return Route{Mode: "direct"}
	}
	return Route{Mode: "custom", Proxy: p.Proxy, User: p.User, Password: p.Password}
}

// For returns a restricted view. In particular the bootstrap resolver may
// use a different proxy from the client which triggered the DNS query.
// Only the active client and (when applicable) the DoH route remain.
func (p Profile) For(service string) Profile {
	dns := p.route(DoH)
	r := p.route(service)
	if p.Routes[service].Mode != "" || r.Mode == "direct" {
		p.Bypass = nil
	}
	p.Proxy, p.User, p.Password = r.Proxy, r.User, r.Password
	p.APTDirect = false
	p.CloudDirect = false
	p.CloudProxyDNS = service == Relay && r.Proxy != "" && p.CloudProxyDNS
	p.GitHubProxyDNS = (service == Release || service == Catalog || service == Addons) && r.Proxy != "" && p.GitHubProxyDNS
	p.Routes = nil
	if p.DNS == "doh" {
		p.Routes = map[string]Route{DoH: dns}
		p.DoHProxy = dns.Proxy != ""
	}
	return p
}
func (p Profile) checkDoH() error {
	dns := p.route(DoH)
	if dns.Proxy == "" {
		return nil
	}
	u, e := url.Parse(dns.Proxy)
	if e != nil || !p.bootstrap(u.Hostname()) {
		return errors.New("请给 DoH 使用的代理提供固定引导 IP，避免循环解析")
	}
	return nil
}
func (p Profile) APTBroker() bool { return p.Routes[APT].Mode == "custom" }

// APTTransport is safe for apt.conf and argv. No credentials are included.
func (p Profile) APTTransport(host string) string {
	if p.APTDirect || p.Routes[APT].Mode == "direct" {
		return "DIRECT"
	}
	if p.APTBroker() {
		return APTBrokerURL + "/"
	}
	if p.Proxy == "" {
		return ""
	}
	if host != "" && p.bypass(host) {
		return "DIRECT"
	}
	return p.EnvironmentProxy() + "/"
}

func (p Profile) Redacted() (Profile, map[string]bool) {
	passwords := map[string]bool{}
	if p.Routes != nil {
		clean := make(map[string]Route, len(p.Routes))
		for id, r := range p.Routes {
			if r.Password != "" {
				passwords[id] = true
			}
			r.Password = ""
			clean[id] = r
		}
		p.Routes = clean
	}
	p.Password = ""
	return p, passwords
}
func (p Profile) HasCredentials() bool {
	if p.User != "" || p.Password != "" {
		return true
	}
	for _, r := range p.Routes {
		if r.Password != "" || r.User != "" {
			return true
		}
	}
	return false
}
