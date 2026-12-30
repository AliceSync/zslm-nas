package transfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

const (
	Account  = "zslm-nas-fetch"
	Socket   = "/run/zslm-nas-fetch/source.sock"
	finished = "X-Zslm-Complete"
)

var (
	errWorker   = errors.New("下载进程未连接或传输中断，请检查下载服务")
	errSite     = errors.New("下载源未返回有效文件，请检查 HTTPS 直链与网络")
	errRedirect = errors.New("服务器返回跳转，已阻止跳转，请使用最终直链")
)

// The worker never receives a user name, destination, digest, file handle
// or disk permission. The URL and network credentials exist only in memory.
type fetchJob struct {
	URL     string         `json:"url"`
	Threads int            `json:"threads"`
	Proxy   string         `json:"proxy,omitempty"`
	Profile netcfg.Profile `json:"network"`
}
type opener func(context.Context, fetchJob) (downloadSource, error)

func (j fetchJob) validate() error {
	if _, e := parseURL(j.URL); e != nil {
		return errURL
	}
	if j.Threads < 1 || j.Threads > MaxThreads {
		return errRange
	}
	p, e := j.Profile.Normalized()
	if e != nil {
		return e
	}
	target, e := netcfg.Proxy(j.Proxy)
	if e != nil {
		return e
	}
	if p.Required && target == "" {
		return netcfg.ErrPolicy
	}
	return nil
}

// Only locally defined status codes cross the boundary. Raw network errors
// and response bodies can contain private headers, links or query strings.
var failureCodes = map[string]error{"url": errURL, "dns": errDNS, "tls": errTLS, "proxy": errProxy, "range": errRange, "size": vault.ErrLimit, "redirect": errRedirect, "site": errSite, "worker": errWorker}

func failureCode(err error) string {
	for code, reason := range failureCodes {
		if errors.Is(err, reason) {
			return code
		}
	}
	return "site"
}

func networkSource(ctx context.Context, j fetchJob) (downloadSource, error) {
	c, err := managedClient(j.Profile, j.Proxy)
	if err != nil {
		return downloadSource{}, err
	}
	source, err := openSource(ctx, c, j.URL, j.Threads)
	if err != nil {
		c.CloseIdleConnections()
		return downloadSource{}, err
	}
	source.ReadCloser = &workerBody{source.ReadCloser, c}
	return source, nil
}

type workerBody struct {
	io.ReadCloser
	client *http.Client
}

func (w *workerBody) Close() error {
	defer w.client.CloseIdleConnections()
	return w.ReadCloser.Close()
}

func fetchHandler(webID int, open opener) http.Handler {
	slots := make(chan struct{}, 2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if webID <= 0 || local.UID(r) != webID {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == "HEAD" && r.RequestURI == "/ready" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != "POST" || r.RequestURI != "/fetch" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var job fetchJob
		if secure.Decode(http.MaxBytesReader(w, r.Body, 128<<10), &job) != nil || job.validate() != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Hour)
		defer cancel()
		source, e := open(ctx, job)
		if e != nil {
			w.Header().Set("X-Zslm-Error", failureCode(e))
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer source.Close()
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("X-Zslm-Size", strconv.FormatInt(source.size, 10))
		h.Set("X-Zslm-Connections", strconv.Itoa(source.threads))
		h.Set("Trailer", finished)
		w.WriteHeader(http.StatusOK)
		// Flush response metadata before a slow origin sends its first bytes.
		if http.NewResponseController(w).Flush() != nil {
			return
		}
		n, e := io.Copy(w, io.LimitReader(source, MaxSize+1))
		if e == nil && n <= MaxSize && (source.size < 0 || n == source.size) {
			h.Set(finished, "yes")
		}
	})
}

// RunWorker owns the public network connections. Only the web UID can
// submit requests on this local socket. This unit has no NAS data mounts.
func RunWorker(ctx context.Context, webID int) error {
	if webID <= 0 || webID == os.Geteuid() {
		return os.ErrPermission
	}
	srv, l, e := local.Listen(Socket, -1, 0666, fetchHandler(webID, networkSource))
	if e != nil {
		return e
	}
	srv.ReadTimeout = 10 * time.Second
	srv.WriteTimeout = 12 * time.Hour
	srv.ErrorLog = log.New(io.Discard, "", 0)
	srv.SetKeepAlivesEnabled(false)
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	e = srv.Serve(l)
	if ctx.Err() != nil && errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}

type workerPeer struct {
	path string
	uid  int
}

func (p workerPeer) request(ctx context.Context, body []byte) (*http.Response, error) {
	if p.uid <= 0 {
		return nil, errWorker
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, e := local.Dial(ctx, p.path)
			if e != nil {
				return nil, errWorker
			}
			// Verify before sending the URL or credentials, even if the socket was
			// removed and replaced between the health check and the job.
			if local.PeerUID(c) != p.uid {
				c.Close()
				return nil, errWorker
			}
			return c, nil
		},
		MaxResponseHeaderBytes: 8192, ResponseHeaderTimeout: 2 * time.Minute,
		DisableKeepAlives: true, DisableCompression: true,
	}
	method, endpoint := "HEAD", "http://worker/ready"
	if body != nil {
		method, endpoint = "POST", "http://worker/fetch"
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if e != nil {
		return nil, errWorker
	}
	req.Header.Set("Content-Type", "application/json")
	// A single RoundTrip cannot follow redirects or inherit an HTTP proxy.
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, errWorker
	}
	return res, nil
}

func Ready(ctx context.Context, uid int) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	r, e := (workerPeer{Socket, uid}).request(ctx, nil)
	if e != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == http.StatusNoContent
}

func (p workerPeer) open(ctx context.Context, j fetchJob) (downloadSource, error) {
	b, e := json.Marshal(j)
	if e != nil || len(b) > 128<<10 {
		return downloadSource{}, errWorker
	}
	r, e := p.request(ctx, b)
	if e != nil {
		return downloadSource{}, e
	}
	if r.StatusCode != http.StatusOK {
		r.Body.Close()
		if reason := failureCodes[r.Header.Get("X-Zslm-Error")]; reason != nil {
			return downloadSource{}, reason
		}
		return downloadSource{}, errWorker
	}
	size, se := strconv.ParseInt(r.Header.Get("X-Zslm-Size"), 10, 64)
	threads, te := strconv.Atoi(r.Header.Get("X-Zslm-Connections"))
	if se != nil || te != nil || size < -1 || size > MaxSize || threads < 1 || threads > j.Threads || r.Header.Get("Content-Type") != "application/octet-stream" {
		r.Body.Close()
		return downloadSource{}, errWorker
	}
	return downloadSource{&verifiedStream{ReadCloser: r.Body, response: r, size: size}, size, threads}, nil
}

// A process exit or a truncated origin is not a successful EOF, including
// when the origin did not supply a length. The vault also verifies SHA-256.
type verifiedStream struct {
	io.ReadCloser
	response       *http.Response
	size, received int64
}

func (s *verifiedStream) Read(b []byte) (int, error) {
	n, e := s.ReadCloser.Read(b)
	s.received += int64(n)
	if s.received > MaxSize {
		return n, vault.ErrLimit
	}
	if e == io.EOF && (s.response.Trailer.Get(finished) != "yes" || s.size >= 0 && s.received != s.size) || e != nil && e != io.EOF {
		return n, errWorker
	}
	return n, e
}
