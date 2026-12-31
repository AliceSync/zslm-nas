// Package protocol defines the small shared contract between a self-hosted
// relay and the unprivileged NAS link. There is no generic destination field.
package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	Version    = "1.1.1"
	Marker     = "zslm-nas-link/1"
	Control    = "/v1/connect"
	Channel    = "/v1/channel"
	MaxStreams = 32
	// Leave room beyond the control stream and all active/idle channels
	// so the NAS can distinguish a draining connection from a busy one.
	TunnelCapacity = MaxStreams + 4
	Heartbeat      = 18 * time.Second
	Timeout        = 60 * time.Second
)

func KeyID(c *x509.Certificate) string { return Fingerprint(c.RawSubjectPublicKeyInfo) }
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
func CanonicalPin(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		if len(parts) != 32 {
			return "", errors.New("请填写完整的 SHA-256 指纹")
		}
		for _, part := range parts {
			if len(part) != 2 {
				return "", errors.New("请核对指纹分组")
			}
		}
		s = strings.Join(parts, "")
	}
	s = strings.ToUpper(s)
	if !secure.Hex(strings.ToLower(s), 32) {
		return "", errors.New("请填写完整的 SHA-256 指纹")
	}
	return s, nil
}
func ValidID(s string) bool { return strings.HasPrefix(s, "cn_") && secure.Hex(s[3:], 16) }
func ValidToken(s string) bool {
	id, secret, ok := strings.Cut(s, ".")
	return ok && secure.Hex(id, 8) && secure.Hex(secret, 32)
}
func AccessID() string {
	var b [16]byte
	rand.Read(b[:])
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}
func ValidAccess(s string) bool {
	return len(s) == 26 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz234567") == ""
}

// Authority accepts only one explicit host and an optional decimal port.
func Authority(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if a, e := netip.ParseAddr(v); e == nil && netcfg.ValidIP(a) {
		return net.JoinHostPort(a.Unmap().String(), "443"), nil
	}
	h, port, e := net.SplitHostPort(v)
	if e != nil {
		if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
			v = strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
		}
		h, port = v, "443"
	}
	if strings.HasPrefix(strings.TrimSpace(raw), "[") {
		if a, err := netip.ParseAddr(h); err != nil || !a.Is6() {
			return "", errors.New("方括号仅用于 IPv6 地址")
		}
	}
	if !netcfg.Host(h) || !netcfg.Port(port) {
		return "", errors.New("仅允许域名或 IP，可带端口")
	}
	if a, e := netip.ParseAddr(h); e == nil {
		h = a.Unmap().String()
	}
	return net.JoinHostPort(h, port), nil
}
func URL(authority string) string {
	h, p, _ := net.SplitHostPort(authority)
	if p == "443" {
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		return "https://" + h
	}
	return "https://" + authority
}
func Matches(input, configured string) bool {
	a, e := Authority(input)
	return e == nil && a == configured && strings.EqualFold(input, strings.TrimSpace(input))
}

// SelfSigned returns two PEM files. Private material stays in the process
// that owns that endpoint. A device key is never a NAS web identity.
func SelfSigned(client bool, names ...string) (cert, key []byte, err error) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, nil, e
	}
	sn, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, nil, e
	}
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: sn, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0), Subject: pkix.Name{CommonName: "ZSLM NAS relay"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if client {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		tmpl.NotAfter = now.AddDate(5, 0, 0)
		tmpl.Subject.CommonName = "ZSLM NAS device"
	}
	for _, n := range names {
		if !netcfg.Host(n) {
			return nil, nil, errors.New("证书主机名无效")
		}
		if a, e := netip.ParseAddr(n); e == nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(a.AsSlice()))
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, e := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &k.PublicKey, k)
	if e != nil {
		return nil, nil, e
	}
	priv, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return nil, nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), nil
}

func VerifyLeaf(leaf *x509.Certificate, host string, client bool) error {
	if leaf == nil || len(leaf.Raw) == 0 || !client && host == "" {
		return errors.New("证书或服务端名称为空")
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	kind := x509.ExtKeyUsageServerAuth
	if client {
		kind = x509.ExtKeyUsageClientAuth
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{kind}, DNSName: host})
	if err != nil {
		return err
	}
	if leaf.IsCA || leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("证书用途不正确")
	}
	return nil
}

func Strict(cs tls.ConnectionState) bool {
	return cs.Version == tls.VersionTLS13 && cs.CurveID == tls.X25519MLKEM768 && cs.NegotiatedProtocol == "h2" && !cs.DidResume && len(cs.PeerCertificates) > 0
}
