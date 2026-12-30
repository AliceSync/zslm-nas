package ports

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestPortTransaction(t *testing.T) {
	dir := t.TempDir()
	cert, err := secure.NewWebTLS(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert.Pair().Leaf)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}
	defer tr.CloseIdleConnections()
	client := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }, Transport: tr, Timeout: 3 * time.Second}
	urls := map[int]string{}
	manager := func() *Manager {
		m := New(dir, cert)
		m.listen = func(port int) (net.Listener, error) {
			if port == 9999 {
				return nil, os.ErrPermission
			}
			ln, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				return nil, e
			}
			scheme := "https://"
			if port == 80 {
				scheme = "http://"
			}
			urls[port] = scheme + ln.Addr().String()
			return ln, nil
		}
		if err := m.Start(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "NAS") })); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		return m
	}
	probe := func(port int, verb string, expect int, loc string) {
		t.Helper()
		r, _ := http.NewRequestWithContext(context.Background(), verb, urls[port]+"/?sensitive", nil)
		r.Host = "invalid.example:123"
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != expect || resp.Header.Get("Location") != loc || expect == 200 && string(b) != "NAS" || strings.Contains(resp.Header.Get("Location"), "sensitive") {
			t.Fatalf("port=%d %v %q", port, resp, string(b))
		}
	}
	m := manager()
	probe(443, "GET", 200, "")
	probe(80, "GET", 307, "https://127.0.0.1/")
	probe(80, "POST", 405, "")
	for _, v := range []Config{{Port: 22}, {Port: 80}, {Port: 443, From443: true}, {Port: 9999}, {Port: 70000}} {
		if m.Try(v) == nil {
			t.Fatal(v)
		}
	}
	candidate := Config{Port: 8443, From443: true}
	if err := m.Try(candidate); err != nil {
		t.Fatal(err)
	}
	probe(8443, "GET", 200, "")
	probe(443, "GET", 200, "")
	first := m.Status().TrialID
	if first == "" || m.Confirm(443, first) == nil || m.Try(candidate) == nil {
		t.Fatal("confirmed through the wrong listener")
	}
	if m.Cancel(first) != nil || m.Status().Trial != nil || m.Status().TrialID != "" || m.Confirm(8443, first) == nil {
		t.Fatal("cancel failed")
	}
	if m.Try(candidate) != nil || m.Confirm(8443, first) == nil || m.Cancel(first) == nil ||
		m.Confirm(8443, "") == nil || m.Cancel("") == nil {
		t.Fatal("stale confirmation or cancellation crossed trial boundaries")
	}
	if m.Confirm(8443, m.Status().TrialID) != nil {
		t.Fatal("new port not confirmed")
	}
	probe(443, "GET", 307, "https://127.0.0.1:8443/")
	probe(80, "GET", 307, "https://127.0.0.1:8443/")
	probe(8443, "GET", 200, "")
	m.Close()
	m = manager()
	if m.Status().Config != candidate {
		t.Fatal(m.Status())
	}
	if m.Try(Config{Port: 8443}) != nil || m.Confirm(8443, m.Status().TrialID) != nil || m.active[443] != nil {
		t.Fatal("443 was not closed")
	}
	if m.Try(Config{Port: 443}) != nil || m.Confirm(443, m.Status().TrialID) != nil {
		t.Fatal("unable to return to 443")
	}
	probe(443, "GET", 200, "")
}

func TestHTTPSAvailableAfterPortConflictOrBrokenConfig(t *testing.T) {
	dir := t.TempDir()
	cert, err := secure.NewWebTLS(dir, "", "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "entrance.json")
	for _, raw := range []string{"{", "{\"port\":25}", "{\"port\":443}"} {
		if err = os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		m := New(dir, cert)
		m.listen = func(port int) (net.Listener, error) {
			if port != 9443 {
				return nil, os.ErrPermission
			}
			return net.Listen("tcp", "127.0.0.1:0")
		}
		if err := m.Start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })); err != nil {
			t.Fatal(err)
		}
		st := m.Status()
		if st.Port != 9443 || st.HTTP || st.Warning == "" {
			t.Fatal(st)
		}
		pool := x509.NewCertPool()
		pool.AddCert(cert.Pair().Leaf)
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
		c := &http.Client{Transport: tr, Timeout: time.Second * 3}
		resp, err := c.Get("https://" + m.active[9443].Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Fatal(resp.StatusCode)
		}
		tr.CloseIdleConnections()
		m.Close()
		if b, e := os.ReadFile(path); e != nil || string(b) != raw {
			t.Fatal("silently overwrote saved entrance")
		}
	}
}
