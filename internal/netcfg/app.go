package netcfg

import (
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Application egress is an additional grant, independent of host firewall
// defaults. It can narrow the destination set, never grant raw host network.
type Destination struct {
	Protocol string `json:"protocol"`
	Target   string `json:"target"`
	Port     int    `json:"port"`
}
type AppNetwork struct {
	Mode  string        `json:"mode"`
	Rules []Destination `json:"rules,omitempty"`
	Route Route         `json:"route"`
}

func (n AppNetwork) Check() error {
	if n.Mode != "off" && n.Mode != "public" && n.Mode != "list" || len(n.Rules) > 64 || n.Mode == "list" && len(n.Rules) == 0 || n.Mode == "off" && len(n.Rules) > 0 {
		return errors.New("请选择关闭、公网或指定目标，指定模式需要填写网络规则")
	}
	for i, d := range n.Rules {
		if d.Port < 1 || d.Port > 65535 || d.Protocol != "https" && d.Protocol != "http" && d.Protocol != "tcp" || d.Target == "" || strings.ToLower(d.Target) != d.Target || slices.Contains(n.Rules[:i], d) {
			return errors.New("应用网络协议、目标或端口无效或重复")
		}
		if ip, e := netip.ParseAddr(d.Target); e == nil {
			if !ValidIP(ip) || ip.Is4In6() || ip.String() != d.Target || !Public(ip) && !ip.IsPrivate() {
				return ErrPolicy
			}
		} else if prefix, e := netip.ParsePrefix(d.Target); e == nil {
			first := prefix.Addr()
			if prefix.Masked() != prefix || first.Is4In6() || prefix.String() != d.Target || prefix.Bits() == 0 || !Public(first) && !first.IsPrivate() {
				return ErrPolicy
			}
			if first.IsPrivate() && !localRange(prefix) {
				return ErrPolicy
			}
		} else if !Name(d.Target) || !strings.Contains(d.Target, ".") || strings.HasSuffix(d.Target, ".localhost") || d.Protocol == "tcp" {
			return errors.New("域名规则须为完整域名且使用 HTTP 或 HTTPS，TCP 请填写 IP 或 CIDR")
		}
	}
	r := n.Route
	switch r.Mode {
	case "inherit", "direct":
		if r.Proxy+r.User+r.Password != "" {
			return ErrProxy
		}
	case "custom":
		value, e := Proxy(r.Proxy)
		if e != nil || value == "" || r.Proxy != value || !validSecret(r.User, r.Password) {
			return ErrProxy
		}
		// Dedicated credentials remain stored independently of system DNS.
		// A future hosts/DoH change must not silently retarget plaintext auth.
		if u, _ := url.Parse(r.Proxy); r.User != "" && u.Scheme != "https" {
			if _, err := netip.ParseAddr(u.Hostname()); err != nil {
				return errors.New("带密码的组件代理请使用 HTTPS 或固定 IP")
			}
		}
		if e = (Profile{Proxy: r.Proxy}).ValidateLocal(); e != nil {
			return e
		}
	default:
		return ErrProxy
	}
	return nil
}
func localRange(prefix netip.Prefix) bool {
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		base := netip.MustParsePrefix(p)
		if base.Contains(prefix.Addr()) && prefix.Bits() >= base.Bits() {
			return true
		}
	}
	return false
}

// Rules are matched before name resolution, including for explicit CIDR
// rules. An unrelated hostname cannot acquire a private IP grant via DNS.
func (n AppNetwork) Permits(proto, target string, port int) bool {
	if n.Mode == "off" || n.Mode != "list" && n.Mode != "public" {
		return false
	}
	ip, err := netip.ParseAddr(target)
	if err == nil {
		if !ValidIP(ip) || !Public(ip) && !ip.IsPrivate() || ip.Is4In6() {
			return false
		}
	} else if !Name(target) || !strings.Contains(target, ".") || proto == "tcp" {
		return false
	}
	if n.Mode == "public" && (proto == "https" && port == 443 || proto == "http" && port == 80) && (err != nil || Public(ip)) {
		return true
	}
	for _, r := range n.Rules {
		if r.Protocol != proto || r.Port != port {
			continue
		}
		if strings.EqualFold(target, r.Target) {
			return true
		}
		if err == nil {
			if p, e := netip.ParsePrefix(r.Target); e == nil && p.Contains(ip) && p.Addr().IsPrivate() == ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}
func (n AppNetwork) Profile(p Profile) (Profile, error) {
	if err := n.Check(); err != nil {
		return Profile{}, err
	}
	if n.Mode == "off" {
		return Profile{}, ErrPolicy
	}
	if p.Required && n.Route.Mode == "direct" {
		return Profile{}, errors.New("系统要求代理，组件不可直连")
	}
	// Snapshot just the global and resolver routes before applying a dedicated
	// component credential. The DoH bootstrap must not inherit that credential.
	active := p.For("")
	switch n.Route.Mode {
	case "direct":
		active.Proxy = ""
		active.User = ""
		active.Password = ""
		active.Bypass = nil
	case "custom":
		active.Proxy = n.Route.Proxy
		active.User = n.Route.User
		active.Password = n.Route.Password
		active.Bypass = nil
	}
	if err := active.ValidateLocal(); err != nil {
		return Profile{}, err
	}
	if active.Required && active.Proxy == "" {
		return Profile{}, ErrPolicy
	}
	return active, nil
}
func (n AppNetwork) Redacted() AppNetwork {
	n.Route.Password = ""
	return n
}

// ComponentTarget is the subset supported by the isolated AutoTask adapter.
// Even an explicit rule cannot give it private-network access.
func ComponentTarget(d Destination) bool {
	if d.Protocol != "http" && d.Protocol != "https" {
		return false
	}
	if a, e := netip.ParseAddr(d.Target); e == nil {
		return Public(a)
	}
	if p, e := netip.ParsePrefix(d.Target); e == nil {
		return Public(p.Addr())
	}
	return Name(d.Target) && strings.Contains(d.Target, ".") && !strings.HasSuffix(d.Target, ".localhost")
}
