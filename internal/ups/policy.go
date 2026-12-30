// Package ups handles a single local NUT USB HID driver or a NUT server
// on a private network. It makes no system changes or power requests.
package ups

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const Period = 10 * time.Second

type Policy struct {
	Mode     string `json:"mode"`
	USB      string `json:"usb,omitempty"`
	Host     string `json:"host,omitempty"`
	Name     string `json:"name,omitempty"`
	TLS      bool   `json:"tls,omitempty"`
	Server   string `json:"server,omitempty"`
	CA       string `json:"ca,omitempty"`
	Shutdown bool   `json:"shutdown"`
	Delay    int    `json:"delay,omitempty"`
	Charge   int    `json:"charge,omitempty"`
}

var (
	validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	validUSB  = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)
)

func (p Policy) Source() Policy {
	p.Shutdown = false
	p.Delay, p.Charge = 0, 0
	return p
}
func (p Policy) Validate() error {
	if p.Mode == "off" {
		if p != (Policy{Mode: "off"}) {
			return errors.New("停用 UPS 时请清除配置")
		}
		return nil
	}
	if p.Delay != 0 && (p.Delay < 30 || p.Delay > 86400) || p.Charge < 0 || p.Charge > 100 || !p.Shutdown && (p.Delay != 0 || p.Charge != 0) {
		return errors.New("自动关机的延迟须为 30 至 86400 秒，电量为 1% 至 100%，填 0 可关闭该条件")
	}
	switch p.Mode {
	case "usb":
		if !validUSB.MatchString(p.USB) || p.Source() != (Policy{Mode: "usb", USB: p.USB}) {
			return errors.New("请仅选择一个受支持的 USB HID 设备")
		}
	case "network":
		ip, e := netip.ParseAddr(p.Host)
		if e != nil || ip.Is4In6() || ip.Zone() != "" || !ip.IsPrivate() && p.Host != "127.0.0.1" && p.Host != "::1" || p.USB != "" || !validName.MatchString(p.Name) {
			return errors.New("NUT 仅连接私有网络 IP 或本机回环地址，请核对设备名")
		}
		if !p.TLS && (p.Server != "" || p.CA != "" || p.Shutdown) {
			return errors.New("明文 NUT 只提供监测，自动关机须启用已验证的 TLS")
		}
		if p.TLS {
			_, e = p.TLSConfig()
			return e
		}
	default:
		return errors.New("UPS 来源无效")
	}
	return nil
}
func (p Policy) TLSConfig() (*tls.Config, error) {
	name := p.Host
	if p.Server != "" {
		if len(p.Server) > 253 {
			return nil, errors.New("证书域名过长")
		}
		for _, part := range strings.Split(p.Server, ".") {
			if !validName.MatchString(part) || strings.Contains(part, "_") || strings.HasSuffix(part, "-") {
				return nil, errors.New("请填写证书中的域名")
			}
		}
		name = p.Server
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
	if p.CA != "" {
		invalid := errors.New("只能导入一张 PEM 格式的 NUT CA 公钥证书")
		if len(p.CA) > 8192 || !strings.HasPrefix(p.CA, "-----BEGIN CERTIFICATE-----") || strings.Count(p.CA, "-----BEGIN") != 1 {
			return nil, invalid
		}
		block, rest := pem.Decode([]byte(p.CA))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || strings.TrimSpace(string(rest)) != "" {
			return nil, invalid
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, invalid
		}
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AddCert(cert)
	}
	return cfg, nil
}

// Sequence only advances on scheduled samples. Reopening a browser,
// testing a connection, or repeatedly refreshing status cannot advance it.
type Sequence struct {
	Since       time.Time
	last        time.Time
	consecutive int
	low         int
}

func (s *Sequence) Observe(now time.Time, p Policy, r *Reading) string {
	if r == nil || !r.Battery || r.Inhibit || p.Validate() != nil || p.Mode == "off" {
		*s = Sequence{}
		return ""
	}
	if !s.last.IsZero() && now.Sub(s.last) < Period/2 {
		return ""
	}
	if s.last.IsZero() || now.Sub(s.last) > 2*Period {
		*s = Sequence{Since: now}
	}
	s.last = now
	s.consecutive++
	if !p.Shutdown {
		return ""
	}
	if r.Low || p.Charge > 0 && r.Charge != nil && *r.Charge <= float64(p.Charge) {
		s.low++
	} else {
		s.low = 0
	}
	if s.consecutive < 3 {
		return ""
	}
	if s.low >= 3 {
		return "UPS 持续报告低电量"
	}
	if p.Delay > 0 && now.Sub(s.Since) >= time.Duration(p.Delay)*time.Second {
		return "UPS 持续使用电池已达到设定时间"
	}
	return ""
}
