package secure

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func verifyWeb(t *testing.T, w *WebTLS, s *httptest.Server, clock time.Time) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(w.Pair().Leaf)
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12, RootCAs: roots, Time: func() time.Time { return clock }}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	r, e := c.Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if !r.TLS.PeerCertificates[0].Equal(w.Pair().Leaf) {
		t.Fatal("serving stale certificate")
	}
}
func TestWebTLSBootClockAndLiveRenewal(t *testing.T) {
	d := t.TempDir()
	w, e := NewWebTLS(d, "", "")
	if e != nil || w.Status().Warning != "" {
		t.Fatal(e, w)
	}
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = w.Config()
	s.StartTLS()
	defer s.Close()
	orig := w.Pair()
	// RTC reads local China time as UTC. First NTP sync moves it back 8h.
	now := time.Now().Add(-8 * time.Hour)
	if e = w.refresh(now); e != nil || w.Pair() != orig {
		t.Fatal(e)
	}
	verifyWeb(t, w, s, now)
	// Larger jumps and normal expiration must renew without restarting.
	for _, now = range []time.Time{time.Now().Add(-8 * 24 * time.Hour), time.Now().AddDate(3, 0, 0), time.Now()} {
		last := w.Status()
		if e = w.refresh(now); e != nil {
			t.Fatal(e)
		}
		if w.Status().Fingerprint == last.Fingerprint || w.Status().Warning == "" || w.Status().Volatile || !orig.PrivateKey.(*ecdsa.PrivateKey).Equal(w.Pair().PrivateKey) {
			t.Fatal("lost identity or failed to renew", w.Status())
		}
		verifyWeb(t, w, s, now)
	}
	if w2, e := NewWebTLS(d, "", ""); e != nil || w2.Status().Fingerprint != w.Status().Fingerprint {
		t.Fatal("not stable across restarts", e)
	}
}
func TestWebTLSFutureCertificateAndCorruption(t *testing.T) {
	d := t.TempDir()
	w, e := NewWebTLS(d, "", "")
	if e != nil {
		t.Fatal(e)
	}
	cert, key := filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
	original, _ := os.ReadFile(key)
	der, e := issueLocal(w.Pair().PrivateKey.(*ecdsa.PrivateKey), time.Now().Add(7*24*time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	if e = Replace(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
		t.Fatal(e)
	}
	if _, _, err := Certificate(cert, key, false); err == nil {
		t.Fatal("strict service accepted invalid date")
	}
	for _, broken := range []string{"future", cert, key} {
		if broken != "future" {
			if e = Replace(broken, []byte("damaged")); e != nil {
				t.Fatal(e)
			}
		}
		w, e = NewWebTLS(d, "", "")
		if e != nil || w.Status().Warning == "" || w.Status().Volatile {
			t.Fatal(e, w)
		}
		saved, _ := os.ReadFile(key)
		if bytes.Equal(original, saved) != (broken != key) {
			t.Fatal("wrong key rotation")
		}
		if _, fp, e := Certificate(cert, key, false); e != nil || fp != w.Status().Fingerprint {
			t.Fatal(e, fp)
		}
	}
}
func TestWebTLSExternalAndTemporaryFallback(t *testing.T) {
	d := t.TempDir()
	ca := filepath.Join(d, "private.pem")
	if e := os.WriteFile(ca, []byte("external data"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(ca, filepath.Join(d, "key.pem")); e != nil {
		t.Fatal(e)
	}
	w, e := NewWebTLS(d, "", "")
	if e != nil || !w.Status().Volatile || !w.Status().Local {
		t.Fatal(e)
	}
	fp := w.Status().Fingerprint
	if e = w.refresh(time.Now()); e != nil || fp != w.Status().Fingerprint {
		t.Fatal("ephemeral TLS must not churn")
	}
	w, e = NewWebTLS(d, ca, ca)
	if e != nil || !w.Status().Local || w.Status().Warning == "" {
		t.Fatal(e)
	}
	if b, _ := os.ReadFile(ca); string(b) != "external data" {
		t.Fatal("overwrote external certificate")
	}
}
