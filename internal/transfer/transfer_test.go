package transfer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func TestAddresses(t *testing.T) {
	for _, v := range []string{"127.0.0.1", "10.1.2.3", "0.0.0.0", "169.254.169.254", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8%eth0", "::ffff:192.168.4.1", "fc00::1", "fe80::1", "64:ff9b::a00:1", "100.77.1.1", "224.1.1.1", "2002:ac10:1::1", "192.0.2.1", "2001:db8::123", "168.63.129.16"} {
		if public(netip.MustParseAddr(v)) {
			t.Error("allowed", v)
		}
	}
	for _, v := range []string{"http://example.com", "ftp://files", "https://host", "https://127.0.0.1/", "https://[::1]/", "https://foo.local/", "https://a:b@example.com", "https://a.com:4443", "file:///etc/hosts", "https://example.org/#x"} {
		if _, e := parseURL(v); e == nil {
			t.Error(v)
		}
	}
	if _, e := parseURL("https://example.org/path?x=1"); e != nil {
		t.Fatal(e)
	}
}
func TestDialResolvesOnce(t *testing.T) {
	good := netip.MustParseAddr("8.8.8.8")
	bad := netip.MustParseAddr("127.0.0.1")
	calls := 0
	resolved := []netip.Addr{good, bad}
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		calls++
		if host != "example.com." {
			t.Fatal(host)
		}
		return resolved, nil
	}
	called := 0
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		called++
		if addr != "8.8.8.8:443" {
			t.Fatal(addr)
		}
		return nil, errors.New("test-only dial")
	}
	f := checkedDial(lookup, dial)
	f(context.Background(), "tcp", "example.com:443")
	if calls != 1 || called != 0 {
		t.Fatal("mixed response accepted")
	}
	resolved = []netip.Addr{good}
	f(context.Background(), "tcp", "example.com:443")
	if calls != 2 || called != 1 {
		t.Fatal("unexpected resolution")
	}
	// LookupNetIP may return IPv4 as IPv4-mapped IPv6. The proxy
	// should receive the same target as it would for a numeric IPv4 URL.
	resolved = []netip.Addr{netip.MustParseAddr("::ffff:8.8.8.8")}
	f(t.Context(), "tcp", "example.com:443")
	if calls != 3 || called != 2 || !resolved[0].Is4In6() {
		t.Fatal("mapped IPv4 must be normalized without modifying resolver data")
	}
	resolved = append(resolved, netip.MustParseAddr("::ffff:10.0.0.7"))
	if _, e := f(t.Context(), "tcp", "example.com:443"); !errors.Is(e, errURL) || called != 2 {
		t.Fatal("mapped private address in a mixed reply must block every dial")
	}
}

func testQueue(t *testing.T) *Queue {
	t.Helper()
	dir := t.TempDir()
	s, e := model.Open(filepath.Join(dir, "state"))
	if e != nil {
		t.Fatal(e)
	}
	e = s.Update(func(s *model.State) error {
		s.Users["admin"] = model.Account{Role: "admin", Revision: 1, Password: secure.Password{Sum: secure.Random(32), Salt: secure.Random(16), Iterations: 600000}}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.MkdirAll(filepath.Join(dir, "local/data"), 0700); e != nil {
		t.Fatal(e)
	}
	fs := vault.New(dir, s)
	queueFile := filepath.Join(dir, "jobs")
	q, e := New(queueFile, fs, false, 0, nil)
	if e != nil {
		t.Fatal(e)
	}
	return q
}

func TestQueueVerifiedPublication(t *testing.T) {
	q := testQueue(t)
	defer q.Close()
	fs, queueFile := q.fs, q.file
	// This transport is injected only in the test. All traffic stays loopback.
	var followed atomic.Bool
	var permitted atomic.Bool
	permitted.Store(true)
	received := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/internal", 302)
		case "/revoke":
			permitted.Store(false)
			w.Write([]byte("good"))
		case "/cancel":
			close(received)
			<-r.Context().Done()
		case "/internal":
			followed.Store(true)
		default:
			w.Write([]byte("good"))
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	client := client()
	client.Transport = tr
	defer client.CloseIdleConnections()
	q.open = func(ctx context.Context, j fetchJob) (downloadSource, error) {
		return openSource(ctx, client, j.URL, j.Threads)
	}
	for _, v := range []struct{ name, hash string }{{"ok", "good"}, {"bad", "wrong"}, {"redirect", "good"}} {
		_, err := q.AddWith("admin", "https://example.com/"+v.name+"?token=private", "/local/"+v.name, secure.Digest(v.hash), 1, "", func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}

	}
	q.wg.Wait()
	if followed.Load() {
		t.Fatal("redirect was followed")
	}
	jobs := q.List("admin", true)
	if jobs[0].Status != "failed" || jobs[1].Status != "failed" || jobs[2].Status != "complete" {
		t.Fatalf("%+v", jobs)
	}
	items, err := fs.List("admin", "/local")
	if err != nil || len(items) != 1 || items[0].Name != "ok" {
		t.Fatal(items, err)
	}
	_, err = q.AddWith("admin", "https://example.com/revoke", "/local/revoke", secure.Digest("good"), 1, "", permitted.Load)
	if err != nil {
		t.Fatal(err)
	}
	q.wg.Wait()
	if q.List("admin", false)[0].Status != "failed" {
		t.Fatal("revoked grant was ignored")
	}
	if _, err = q.AddWith("admin", "https://example.com/cancel", "/local/cancel", secure.Digest("good"), 1, "", func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("no request")
	}
	if len(q.List("member", false)) != 0 || !errors.Is(q.Cancel("member", q.List("admin", true)[0].ID, false), os.ErrNotExist) {
		t.Fatal("unrelated user may inspect or cancel task")
	}
	q.Revoke("admin")
	q.wg.Wait()
	items, err = fs.List("admin", "/local")
	if q.List("admin", true)[0].Status != "cancelled" || err != nil || len(items) != 1 {
		t.Fatal("aborted task published")
	}
	b, _ := os.ReadFile(queueFile)
	if strings.Contains(string(b), "private") {
		t.Fatal("persisted token")
	}
}

func TestFailureRedaction(t *testing.T) {
	for _, entry := range []struct{ cause, expected error }{
		{errDNS, errDNS}, {errURL, errURL}, {&tls.CertificateVerificationError{Err: errors.New("untrusted issuer")}, errTLS},
	} {
		err := connectionError(&url.Error{Op: "Get", URL: "https://example.com/?secret=value", Err: entry.cause})
		if err != entry.expected || strings.Contains(err.Error(), "secret") {
			t.Fatal(err)
		}
	}
}
