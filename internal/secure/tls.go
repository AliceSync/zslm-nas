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
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"syscall"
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
	kb, e := readTLSFile(key, true)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	cb := kb
	if cert != key {
		cb, e = readTLSFile(cert, false)
		if e != nil {
			return tls.Certificate{}, "", e
		}
	}
	pair, e := tls.X509KeyPair(cb, kb)
	if e != nil {
		return tls.Certificate{}, "", e
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return tls.Certificate{}, "", e
	}
	now := time.Now()
	if !now.Before(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return tls.Certificate{}, "", errors.New("证书已过期或系统时间错误")
	}
	pair.Leaf = leaf
	sum := sha256.Sum256(leaf.Raw)
	return pair, strings.ToUpper(hex.EncodeToString(sum[:])), nil
}

// Read the actual file descriptor non-blocking. A misconfigured certificate
// can be a named pipe or device. The public chain may be a rotation symlink,
// but the private key must still be a regular file with restrictive mode.
func readTLSFile(path string, private bool) ([]byte, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if private {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 1 << 20
	if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit {
		return nil, errors.New("TLS 文件须为 1 MiB 内的普通文件")
	}
	if private && st.Mode().Perm() != 0600 && st.Mode().Perm() != 0640 {
		return nil, errors.New("TLS 私钥须为权限 0600 或 0640 的普通文件")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != st.Size() {
		return nil, errors.New("TLS 文件正在变更，请稍后重试")
	}
	return b, nil
}

func generate(cert, key string) error {
	priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	der, e := issueLocal(priv, time.Now())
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

// Linux UTS hostnames need not be valid DNS names. Never let an invalid
// label abort local certificate issuance, or introduce wildcard names.
func localNames(hostname string) []string {
	names := []string{"localhost"}
	n := strings.ToLower(strings.TrimSuffix(hostname, "."))
	if n == "localhost" || len(n) > 253 || net.ParseIP(n) != nil {
		return names
	}
	for _, label := range strings.Split(n, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return names
		}
		for _, r := range label {
			if !(r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
				return names
			}
		}
	}
	names = append(names, n)
	if !strings.Contains(n, ".") {
		names = append(names, n+".local")
	}
	return names
}

// Cover first boot with a local-time RTC before NTP sets UTC. Larger jumps
// and normal renewal are handled separately by the NAS listener.
func issueLocal(priv *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	sn, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, e
	}
	tpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "ZSLM NAS local"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}}
	host, _ := os.Hostname()
	tpl.DNSNames = localNames(host)
	addrs, _ := net.InterfaceAddrs() // a missing NIC must not prevent HTTPS startup
	for _, addr := range addrs {
		if ip, _, err := net.ParseCIDR(addr.String()); err == nil && (ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast()) {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		}
	}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if e != nil {
		return nil, e
	}
	return der, nil
}
