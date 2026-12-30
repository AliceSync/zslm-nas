package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParallelVerifiedOrder(t *testing.T) {
	data := bytes.Repeat([]byte("hello,作死Nas.\n"), 850013)
	var current, top atomic.Int32
	both := make(chan struct{})
	var once sync.Once
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a, b int
		if n, e := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &a, &b); n != 2 || e != nil || b >= len(data) || a < 0 || a > b {
			w.WriteHeader(400)
			return
		}
		if a > 0 {
			if r.Header.Get("If-Match") != `"revision-1"` {
				w.WriteHeader(412)
				return
			}
			count := current.Add(1)
			defer current.Add(-1)
			for old := top.Load(); count > old && !top.CompareAndSwap(old, count); old = top.Load() {
			}
			if count >= 2 {
				once.Do(func() { close(both) })
			}
			select {
			case <-both:
			case <-time.After(5 * time.Second):
				t.Error("second request never arrived")
				return
			}
			if int64(a) == pieceSize {
				time.Sleep(25 * time.Millisecond)
			}
		}
		w.Header().Set("ETag", `"revision-1"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", a, b, len(data)))
		w.WriteHeader(206)
		w.Write(data[a : b+1])
	}))
	defer srv.Close()
	src, e := openSource(t.Context(), srv.Client(), srv.URL, 3)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	b, e := io.ReadAll(src)
	if e != nil || !bytes.Equal(data, b) || src.threads != 3 || top.Load() < 2 || top.Load() > 3 {
		t.Fatalf("%v bytes=%d threads=%d simultaneous=%d", e, len(b), src.threads, top.Load())
	}
}
func TestSingleFallbackAndRangeRefusal(t *testing.T) {
	for _, kind := range []string{"no-range", "empty", "incorrect bounds", "changed", "extra", "short", "redirect", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			data := make([]byte, pieceSize)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch kind {
				case "no-range":
					io.WriteString(w, "complete")
					return
				case "empty":
					if r.Header.Get("Range") != "" {
						w.WriteHeader(416)
					}
					return
				}
				w.Header().Set("ETag", `"v1"`)
				if strings.HasPrefix(r.Header.Get("Range"), "bytes=0-") {
					w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", pieceSize-1, pieceSize*2))
					w.WriteHeader(206)
					w.Write(data)
					return
				}
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", pieceSize, pieceSize*2-1, pieceSize*2))
				switch kind {
				case "incorrect bounds":
					w.Header().Set("Content-Range", "bytes 1-5/7")
				case "changed":
					w.Header().Set("ETag", `"v2"`)
				case "redirect":
					w.WriteHeader(302)
					return
				case "cancel":
					<-r.Context().Done()
					return
				}
				w.WriteHeader(206)
				if kind == "short" {
					w.Write(data[:10])
					return
				}
				w.Write(data)
				if kind == "extra" {
					w.Write([]byte("trailing"))
				}
			}))
			defer srv.Close()
			src, e := openSource(t.Context(), srv.Client(), srv.URL, 4)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "cancel" {
				done := make(chan struct{})
				go func() { src.Close(); close(done) }()
				select {
				case <-done:
				case <-time.After(4 * time.Second):
					t.Fatal("workers did not exit")
				}
				return
			}
			defer src.Close()
			b, e := io.ReadAll(src)
			if kind == "no-range" || kind == "empty" {
				if e != nil || src.threads != 1 || kind == "empty" && len(b) != 0 || kind == "no-range" && string(b) != "complete" {
					t.Error(kind, e)
				}
			} else if e == nil {
				t.Fatal("should refuse", kind)
			}
		})
	}
}
func TestConnectDoesNotDelegateDNS(t *testing.T) {
	var calls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "CONNECT" || r.Host != "93.184.216.34:443" {
			t.Errorf("request %s %s", r.Method, r.Host)
			w.WriteHeader(400)
			return
		}
		conn, buf, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		buf.Flush()
		io.Copy(conn, conn)
	}))
	defer proxy.Close()
	tunnelDial, e := tunnel(proxy.URL)
	if e != nil {
		t.Fatal(e)
	}
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host == "private.example." {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	dial := checkedDial(lookup, tunnelDial)
	if _, e = dial(t.Context(), "tcp", "private.example:443"); !errors.Is(e, errURL) || calls.Load() != 0 {
		t.Fatal("contacted proxy for blocked destination", e)
	}
	c, e := dial(t.Context(), "tcp", "public.example:443")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e = c.Write([]byte("test")); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 4)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "test" || calls.Load() != 1 {
		t.Fatal("invalid tunnel", e)
	}
	if _, e = tunnel("http://user:pass@localhost:8888"); e == nil {
		t.Fatal("credentials accepted")
	}

}

// The simulated proxy sees only the pinned IP. It always connects to this
// test's HTTPS listener, whose certificate authenticates example.com.
func TestParallelThroughConnect(t *testing.T) {
	data := bytes.Repeat([]byte("local-segment\n"), 1220000)
	// Force real overlap after the probe. Fast sequential requests must
	// not satisfy the test simply by reporting the configured limit.
	ready := make(chan struct{})
	var readyOnce sync.Once
	var busy atomic.Int32
	var deny atomic.Bool
	defer readyOnce.Do(func() { close(ready) })
	var tunnels, segments atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != "example.com" || r.Host != "example.com" || r.URL.Path != "/test-file" {
			t.Errorf("lost TLS hostname or path")
			w.WriteHeader(400)
			return
		}
		segments.Add(1)
		if part := r.Header.Get("Range"); part != "" && !strings.HasPrefix(part, "bytes=0-") {
			if r.Header.Get("If-Match") != "\"unique\"" {
				t.Error("missing version validator")
			}
			if busy.Add(1) >= MaxThreads {
				readyOnce.Do(func() { close(ready) })
			}
			defer busy.Add(-1)
			select {
			case <-ready:
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Second):
				t.Error("no simultaneous range requests")
				return
			}
			if r.URL.Query().Get("test") == "revoke" {
				deny.Store(true)
			}
		}
		w.Header().Set("ETag", `"unique"`)
		http.ServeContent(w, r, "test-file", time.Time{}, bytes.NewReader(data))
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "93.184.216.34:443" || r.RequestURI != r.Host {
			t.Errorf("invalid CONNECT target")
			w.WriteHeader(403)
			return
		}
		tunnels.Add(1)
		dst, e := net.DialTimeout("tcp", origin.Listener.Addr().String(), 3*time.Second)
		if e != nil {
			t.Error(e)
			w.WriteHeader(502)
			return
		}
		defer dst.Close()
		conn, rw, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		rw.Flush()
		done := make(chan struct{})
		go func() { defer close(done); io.Copy(dst, rw); dst.Close() }()
		io.Copy(conn, dst)
		conn.Close()
		<-done
	}))
	defer proxy.Close()
	dial, e := tunnel(proxy.URL)
	if e != nil {
		t.Fatal(e)
	}
	testClient := client()
	defer testClient.CloseIdleConnections()
	tr := testClient.Transport.(*http.Transport)
	tr.TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.DialContext = checkedDial(func(_ context.Context, _, name string) ([]netip.Addr, error) {
		if name != "example.com." {
			return nil, errDNS
		}
		// The system resolver can expose an A record as a mapped address.
		return []netip.Addr{netip.MustParseAddr("::ffff:93.184.216.34")}, nil
	}, dial)
	// Inject the test certificate and DNS resolver at the HTTP boundary.
	// Use the real queue, ACL, staging, hash verification and publication.
	q := testQueue(t)
	q.open = func(ctx context.Context, j fetchJob) (downloadSource, error) {
		return openSource(ctx, testClient, j.URL, j.Threads)
	}
	defer q.Close()
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, name := range []string{"publish", "mismatch", "revoke"} {
		want := digest
		if name == "mismatch" {
			want = strings.Repeat("0", 64)
		}
		_, err := q.AddWith("admin", "https://example.com/test-file?test="+name, "/local/"+name, want, MaxThreads, "", func() bool { return !deny.Load() })
		if err != nil {
			t.Fatal(err)
		}
		q.wg.Wait()
		job := q.List("admin", false)[0]
		f, _, err := q.fs.Read("admin", "/local/"+name)
		if name != "publish" {
			if f != nil {
				f.Close()
			}
			if !errors.Is(err, os.ErrNotExist) || job.Status != "failed" {
				t.Fatalf("%s published: %v, %v", name, job, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("read %v: %v", job, err)
		}
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || !bytes.Equal(data, got) || job.Status != "complete" || job.Bytes != int64(len(data)) || job.Total != job.Bytes || job.Connections != MaxThreads || segments.Load() < MaxThreads+1 || tunnels.Load() < MaxThreads {
			t.Fatalf("through proxy: %v %d bytes, %d tunnels, %d segments, job %+v", err, len(got), tunnels.Load(), segments.Load(), job)
		}
	}
}
