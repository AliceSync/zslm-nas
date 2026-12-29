package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/vault"
)

const MaxThreads = 8
const pieceSize int64 = 2 << 20

var errRange = errors.New("服务器分段响应不一致或文件已改变，已停止下载")

func fetchPart(ctx context.Context, c *http.Client, raw string, offset, end int64, etag string) (*http.Response, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if e != nil {
		return nil, errURL
	}
	req.Header.Set("User-Agent", "ZSLM-NAS")
	req.Header.Set("Accept-Encoding", "identity")
	if end >= offset {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, end))
	}
	if etag != "" {
		req.Header.Set("If-Match", etag)
	}
	resp, e := c.Do(req)
	if e != nil {
		return nil, connectionError(e)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, errors.New("服务器返回跳转，已阻止跳转，请使用最终直链")
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		resp.Body.Close()
		return nil, errRange
	}
	return resp, nil
}
func checkRange(r *http.Response, start, total int64, tag string) (int64, int64, error) {
	if r.StatusCode != http.StatusPartialContent || len(r.Header.Values("Content-Range")) != 1 || tag != "" && r.Header.Get("ETag") != tag {
		return 0, 0, errRange
	}
	span, num, ok := strings.Cut(r.Header.Get("Content-Range"), "/")
	n, e := strconv.ParseInt(num, 10, 64)
	if !ok || e != nil || n <= start || n > MaxSize || total > 0 && n != total || strconv.FormatInt(n, 10) != num {
		if e == nil && n > MaxSize {
			return 0, 0, vault.ErrLimit
		}
		return 0, 0, errRange
	}
	end := min(n, start+pieceSize) - 1
	length := end - start + 1
	if span != fmt.Sprintf("bytes %d-%d", start, end) || r.ContentLength >= 0 && r.ContentLength != length {
		return 0, 0, errRange
	}
	return length, n, nil
}
func readPart(resp *http.Response, size int64) ([]byte, error) {
	defer resp.Body.Close()
	data := make([]byte, size)
	if _, e := io.ReadFull(resp.Body, data); e != nil {
		return nil, errRange
	}
	var extra [1]byte
	if n, e := resp.Body.Read(extra[:]); n != 0 || e != io.EOF {
		return nil, errRange
	}
	return data, nil
}

type downloadSource struct {
	io.ReadCloser
	size    int64
	threads int
}
type part struct {
	data []byte
	err  error
}
type cancelReader struct {
	*io.PipeReader
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *cancelReader) Close() error {
	r.cancel()
	e := r.PipeReader.Close()
	<-r.done
	return e
}

// Each stripe owns one unbuffered channel. A fast origin cannot fill memory
// while a previous stripe stalls, and only ordered bytes reach the vault.
func parallel(parent context.Context, c *http.Client, raw string, total int64, threads int, tag string, initial []byte) downloadSource {
	ctx, cancel := context.WithCancel(parent)
	pr, pw := io.Pipe()
	stop := make(chan struct{})
	parts := (total + pieceSize - 1) / pieceSize
	threads = min(threads, int(parts-1))
	queues := make([]chan part, threads)
	var wg sync.WaitGroup
	for i := range queues {
		out := make(chan part)
		queues[i] = out
		wg.Go(func() {
			for order := int64(i + 1); order < parts; order += int64(threads) {
				if ctx.Err() != nil {
					return
				}
				begin := order * pieceSize
				segCtx, done := context.WithTimeout(ctx, 3*time.Minute)
				r, err := fetchPart(segCtx, c, raw, begin, min(begin+pieceSize, total)-1, tag)
				var b []byte
				if err == nil {
					var size int64
					size, _, err = checkRange(r, begin, total, tag)
					if err == nil {
						b, err = readPart(r, size)
					} else {
						r.Body.Close()
					}
				}
				done()
				select {
				case <-ctx.Done():
					return
				case out <- part{b, err}:
				}
				if err != nil {
					return
				}
			}
		})
	}
	go func() {
		defer close(stop)
		defer wg.Wait()
		defer cancel()
		_, err := pw.Write(initial)
		for number := int64(1); number < parts && err == nil; number++ {
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case item := <-queues[(number-1)%int64(threads)]:
				err = item.err
				if err == nil {
					_, err = pw.Write(item.data)
				}
			}
		}
		pw.CloseWithError(err)
	}()
	return downloadSource{&cancelReader{pr, cancel, stop}, total, threads}
}

func openSource(ctx context.Context, c *http.Client, raw string, threads int) (downloadSource, error) {
	if threads < 1 || threads > MaxThreads {
		return downloadSource{}, errRange
	}
	end := int64(-1)
	if threads > 1 {
		end = pieceSize - 1
	}
	resp, e := fetchPart(ctx, c, raw, 0, end, "")
	if e != nil {
		return downloadSource{}, e
	}
	if threads > 1 && resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		resp.Body.Close()
		resp, e = fetchPart(ctx, c, raw, 0, -1, "")
		if e != nil {
			return downloadSource{}, e
		}
		threads = 1
	}
	if resp.StatusCode == 200 {
		if resp.ContentLength > MaxSize {
			resp.Body.Close()
			return downloadSource{}, vault.ErrLimit
		}
		return downloadSource{resp.Body, resp.ContentLength, 1}, nil
	}
	if resp.StatusCode != 206 || threads == 1 {
		resp.Body.Close()
		return downloadSource{}, fmt.Errorf("下载站点返回 HTTP %d", resp.StatusCode)
	}
	size, total, e := checkRange(resp, 0, 0, "")
	if e != nil {
		resp.Body.Close()
		return downloadSource{}, e
	}
	etag := resp.Header.Get("ETag")
	if len(etag) < 2 || len(etag) > 256 || etag[0] != '"' || etag[len(etag)-1] != '"' {
		etag = ""
	}
	if total == size {
		return downloadSource{resp.Body, total, 1}, nil
	}
	bytes, e := readPart(resp, size)
	if e != nil {
		return downloadSource{}, e
	}
	return parallel(ctx, c, raw, total, threads, etag, bytes), nil
}
