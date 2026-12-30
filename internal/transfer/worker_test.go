package transfer

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func testPeer(t *testing.T, webID int, open opener) workerPeer {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("production endpoints require non-root peer credentials")
	}
	addr := filepath.Join(t.TempDir(), "fetch.sock")
	srv, l, e := local.Listen(addr, -1, 0600, fetchHandler(webID, open))
	if e != nil {
		t.Fatal(e)
	}
	srv.SetKeepAlivesEnabled(false)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		srv.Close()
		if e := <-done; !errors.Is(e, http.ErrServerClosed) {
			t.Error(e)
		}
	})
	return workerPeer{addr, os.Geteuid()}
}

func TestLocalWorkerRequiresBothCredentials(t *testing.T) {
	uid := os.Geteuid()
	var calls atomic.Int32
	fake := func(ctx context.Context, j fetchJob) (downloadSource, error) {
		calls.Add(1)
		return downloadSource{}, errTLS
	}
	p := testPeer(t, uid, fake)
	other := testPeer(t, uid+1, fake)
	resp, e := p.request(t.Context(), nil)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
	j := fetchJob{URL: "https://example.com/download?auth=secret", Threads: 3}
	if _, e := other.open(t.Context(), j); !errors.Is(e, errWorker) {
		t.Fatal("wrong client UID accepted", e)
	}
	bad := workerPeer{p.path, uid + 1}
	if _, e := bad.open(t.Context(), j); !errors.Is(e, errWorker) {
		t.Fatal("wrong worker UID accepted", e)
	}
	for _, v := range []fetchJob{
		{URL: "https://127.0.0.1", Threads: 1},
		{URL: j.URL, Threads: 0},
		{URL: j.URL, Threads: MaxThreads + 1},
		{URL: j.URL, Threads: 1, Profile: netcfg.Profile{Required: true}},
	} {
		if _, e := p.open(t.Context(), v); e == nil {
			t.Fatal("accepted invalid job")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("sent rejected job to the network engine")
	}
	if _, e := p.open(t.Context(), j); !errors.Is(e, errTLS) || strings.Contains(e.Error(), "secret") || calls.Load() != 1 {
		t.Fatal(e)
	}
}

type badReader struct{}

func (badReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestIsolatedWorkerPublishesOnlyCompletedStreams(t *testing.T) {
	q := testQueue(t)
	defer q.Close()
	var body = "data"
	test := testPeer(t, os.Geteuid(), func(_ context.Context, j fetchJob) (downloadSource, error) {
		var reader io.Reader = strings.NewReader(body)
		total := int64(len(body))
		switch {
		case strings.Contains(j.URL, "unknown"):
			total = -1
		case strings.Contains(j.URL, "truncated"):
			total++
		case strings.Contains(j.URL, "cut"):
			reader = io.MultiReader(reader, badReader{})
			total = -1
		case strings.Contains(j.URL, "error"):
			return downloadSource{}, errors.New("job credential must not appear")
		}
		return downloadSource{io.NopCloser(reader), total, j.Threads}, nil
	})
	q.open = test.open
	for _, name := range []string{"valid", "unknown", "truncated", "cut", "error", "stopped"} {
		if name == "stopped" {
			q.open = workerPeer{test.path, os.Geteuid() + 1}.open
		}
		dest := "/local/" + name
		if _, e := q.AddWith("admin", "https://example.com/"+name+"?access=hidden", dest, secure.Digest(body), 4, "", func() bool { return true }); e != nil {
			t.Fatal(e)
		}
		q.wg.Wait()
		task := q.List("admin", true)[0]
		_, e := q.fs.Stat("admin", dest)
		if name == "valid" || name == "unknown" {
			if task.Status != "complete" || task.Connections != 4 || task.Bytes != 4 || e != nil {
				t.Fatalf("lost valid stream %s %+v %v", name, task, e)
			}
		} else if task.Status != "failed" || !errors.Is(e, os.ErrNotExist) {
			t.Fatalf("published failed stream %s %+v %v", name, task, e)
		}
	}
	data, e := os.ReadFile(q.file)
	if e != nil || strings.Contains(string(data), "credential") || strings.Contains(string(data), "hidden") {
		t.Fatal("secret in task history", e)
	}
}

func TestClosingStreamCancelsWorker(t *testing.T) {
	done := make(chan struct{})
	endpoint := testPeer(t, os.Geteuid(), func(ctx context.Context, j fetchJob) (downloadSource, error) {
		r, w := io.Pipe()
		go func() { <-ctx.Done(); w.CloseWithError(ctx.Err()); close(done) }()
		return downloadSource{r, -1, 1}, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	src, e := endpoint.open(ctx, fetchJob{URL: "https://example.com/file", Threads: 1})
	if e != nil {
		t.Fatal(e)
	}
	src.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker still waiting on upstream after close")
	}
}
