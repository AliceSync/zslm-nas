package secure

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

// The NAS can issue a local HTTPS certificate independently of the cloud
// relay. Never relax Certificate's strict validation for pinned services.
type TLSStatus struct {
	Fingerprint string    `json:"fingerprint"`
	Until       time.Time `json:"until"`
	Local       bool      `json:"local"`
	Volatile    bool      `json:"volatile,omitempty"`
	Warning     string    `json:"warning,omitempty"`
}
type livePair struct {
	pair   *tls.Certificate
	status TLSStatus
}
type WebTLS struct {
	dir, cert, key string
	current        atomic.Pointer[livePair]
	changed        chan struct{}
}

func NewWebTLS(dir, cert, key string) (*WebTLS, error) {
	w := &WebTLS{dir: dir, cert: cert, key: key, changed: make(chan struct{}, 1)}
	if err := w.refresh(time.Now()); err != nil {
		return nil, err
	}
	return w, nil
}
func (w *WebTLS) Status() TLSStatus        { return w.current.Load().status }
func (w *WebTLS) Pair() *tls.Certificate   { return w.current.Load().pair }
func (w *WebTLS) Changed() <-chan struct{} { return w.changed }
func (w *WebTLS) Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return w.Pair(), nil }}
}

func (w *WebTLS) Watch(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := w.refresh(time.Now()); err != nil {
				log.Printf("保留当前 HTTPS 证书，稍后重试签发: %v", err)
			}
		}
	}
}

// Never block on a FIFO, traverse a symlink or parse an unbounded blob in
// the automatically maintained directory. Read the key only if it is private.
func localPEM(path string, key bool) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() > 65536 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Mode().Perm()&0022 != 0 || key && st.Mode().Perm() != 0600 {
		return nil, os.ErrPermission
	}
	return io.ReadAll(io.LimitReader(f, 65537))
}

func localKey(b []byte) *ecdsa.PrivateKey {
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) > 0 {
		return nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	k, ok := key.(*ecdsa.PrivateKey)
	if err != nil || !ok || k.Curve != elliptic.P256() {
		return nil
	}
	return k
}

func validLocal(crt, key []byte, now time.Time) *tls.Certificate {
	p, e := tls.X509KeyPair(crt, key)
	if e != nil || len(p.Certificate) != 1 {
		return nil
	}
	leaf, e := x509.ParseCertificate(p.Certificate[0])
	if e != nil || leaf.Subject.CommonName != "ZSLM NAS local" || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Add(30*24*time.Hour).Before(leaf.NotAfter) ||
		leaf.VerifyHostname("localhost") != nil || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return nil
	}
	p.Leaf = leaf
	return &p
}

func (w *WebTLS) localPair(now time.Time, old *livePair) (*tls.Certificate, TLSStatus, error) {
	status := TLSStatus{Local: true}
	cpath, kpath := filepath.Join(w.dir, "cert.pem"), filepath.Join(w.dir, "key.pem")
	if w.cert != "" || w.key != "" {
		cpath, kpath = filepath.Join(w.dir, "fallback-cert.pem"), filepath.Join(w.dir, "fallback-key.pem")
	}
	cb, ce := localPEM(cpath, false)
	kb, ke := localPEM(kpath, true)
	k := localKey(kb)
	if k != nil && ce == nil && ke == nil {
		if pair := validLocal(cb, kb, now); pair != nil {
			return pair, status, nil
		}
	}
	if !errors.Is(ce, os.ErrNotExist) || !errors.Is(ke, os.ErrNotExist) || old != nil {
		status.Warning = "本机证书已重新签发，请核对系统时间和控制台显示的新指纹。"
	}
	// Keep a usable key through clock changes and certificate renewal.
	// A damaged or non-private key is never trusted.
	saveKey := k == nil
	if saveKey {
		var err error
		if old != nil && old.status.Local && old.status.Volatile {
			k, _ = old.pair.PrivateKey.(*ecdsa.PrivateKey)
		}
		if k == nil {
			k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		if err != nil {
			return nil, status, err
		}
		pk, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			return nil, status, e
		}
		kb = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
		if status.Warning != "" {
			status.Warning = "本机证书或私钥缺失、损坏或权限异常，已更换密钥。请核对控制台指纹。"
		}
	}
	var der []byte
	if old != nil && old.status.Local && old.status.Volatile && old.pair.PrivateKey.(*ecdsa.PrivateKey).Equal(k) && !now.Before(old.pair.Leaf.NotBefore) && now.Add(30*24*time.Hour).Before(old.pair.Leaf.NotAfter) {
		der = old.pair.Leaf.Raw
	} else {
		var e error
		der, e = issueLocal(k, now)
		if e != nil {
			return nil, status, e
		}
	}
	cb = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pair := validLocal(cb, kb, now)
	if pair == nil {
		return nil, status, errors.New("本机 HTTPS 证书自检失败")
	}
	// Replace only managed regular files, never an administrator's link,
	// device or configured external certificate. The in-memory pair is valid
	// even when writing these two files is not possible.
	unsafe := func(path string) bool {
		st, err := os.Lstat(path)
		return err == nil && !st.Mode().IsRegular() || err != nil && !errors.Is(err, os.ErrNotExist)
	}
	collision := func(path string) bool {
		p, e := filepath.Abs(path)
		return e != nil || p == cpath || p == kpath
	}
	if collision(w.cert) || collision(w.key) || unsafe(cpath) || unsafe(kpath) || saveKey && Replace(kpath, kb) != nil || Replace(cpath, cb) != nil {
		status.Volatile = true
		status.Warning = "无法持久化本机证书，正在使用临时 HTTPS 证书。请检查系统盘空间、证书文件和目录权限，重启后指纹可能变化。"
	}
	return pair, status, nil
}

func (w *WebTLS) refresh(now time.Time) error {
	old := w.current.Load()
	custom := w.cert != "" || w.key != ""
	if old != nil && !custom && !old.status.Volatile && !now.Before(old.pair.Leaf.NotBefore) && now.Add(30*24*time.Hour).Before(old.pair.Leaf.NotAfter) {
		return nil
	}
	var p *tls.Certificate
	var status TLSStatus
	if custom {
		if pair, _, err := Certificate(w.cert, w.key, false); err == nil {
			p = &pair
		} else if old != nil && !old.status.Local && !now.Before(old.pair.Leaf.NotBefore) && now.Before(old.pair.Leaf.NotAfter) {
			p = old.pair
			status.Warning = "自备证书无法重新加载，暂用已验证且仍有效的证书。请核对文件和权限。"
		}
	}
	if p == nil {
		var err error
		p, status, err = w.localPair(now, old)
		if err != nil {
			return err
		}
		if custom {
			status.Warning = "自备证书不可用，管理页正在使用本机证书。请核对控制台指纹、时间和自备证书配置。" + status.Warning
		}
	}
	status.Fingerprint = fmt.Sprintf("%X", sha256.Sum256(p.Certificate[0]))
	status.Until = p.Leaf.NotAfter
	if old != nil && old.status == status {
		return nil
	}
	w.current.Store(&livePair{pair: p, status: status})
	if old != nil && old.status.Fingerprint != status.Fingerprint {
		log.Printf("HTTPS 证书 SHA-256 %s", status.Fingerprint)
		select {
		case w.changed <- struct{}{}:
		default:
		}
	}
	if status.Warning != "" {
		log.Print(status.Warning)
	}
	return nil
}
