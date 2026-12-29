package secure

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// Certificate creates a per-install key only if both files are absent. A
// partial pair, bad permissions, or an expired certificate fails closed.
func Certificate(cert, key string, create bool) (tls.Certificate, string, error) {
	_, ec := os.Lstat(cert)
	_, ek := os.Lstat(key)
	if create && errors.Is(ec, os.ErrNotExist) && errors.Is(ek, os.ErrNotExist) {
		if e := generate(cert, key); e != nil {
			return tls.Certificate{}, "", e
		}
	}
	st, e := os.Lstat(key)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	if !st.Mode().IsRegular() || (st.Mode().Perm() != 0600 && st.Mode().Perm() != 0640) {
		return tls.Certificate{}, "", errors.New("TLS 私钥须为权限 0600 或 0640 的普通文件")
	}
	pair, e := tls.LoadX509KeyPair(cert, key)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return tls.Certificate{}, "", e
	}
	if time.Now().After(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
		return tls.Certificate{}, "", errors.New("证书已过期或系统时间错误")
	}
	pair.Leaf = leaf
	sum := sha256.Sum256(leaf.Raw)
	return pair, strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

func generate(cert, key string) error {
	priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	sn, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return e
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "ZSLM NAS local"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}}
	if n, e := os.Hostname(); e == nil && n != "" {
		tpl.DNSNames = append(tpl.DNSNames, n, n+".local")
	}
	addrs, e := net.InterfaceAddrs()
	if e != nil {
		return e
	}
	for _, addr := range addrs {
		if ip, _, err := net.ParseCIDR(addr.String()); err == nil && (ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		}
	}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if e != nil {
		return e
	}
	pk, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		return e
	}
	if e = Replace(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})); e != nil {
		return e
	}
	return Replace(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
