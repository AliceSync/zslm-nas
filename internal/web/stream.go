package web

import (
	"context"
	"io"
	"net/http"
	"os"
	"time"
)

// Refresh the HTTP stream deadline only while data is being transferred.
// Long healthy uploads should not fail solely because a fixed timeout expired.
// Re-check the original session/token periodically, with a hard lifetime cap.
type flow struct {
	ctx         context.Context
	deadline    func(time.Time) error
	authorize   func() bool
	check, stop time.Time
}

func (s *Server) sessionFlow(a session) func() bool {
	return func() bool { _, ok := s.valid(a.ID, true); return ok }
}
func (f *flow) allow() error {
	if e := f.ctx.Err(); e != nil {
		return e
	}
	now := time.Now()
	if now.Before(f.check) {
		return nil
	}
	if now.After(f.stop) || !f.authorize() {
		return os.ErrPermission
	}
	f.check = now.Add(10 * time.Second)
	return f.deadline(now.Add(2 * time.Minute))
}

type uploadStream struct {
	io.Reader
	flow
}

func (s *uploadStream) Read(p []byte) (int, error) {
	if e := s.allow(); e != nil {
		return 0, e
	}
	return s.Reader.Read(p)
}
func uploadBody(w http.ResponseWriter, r *http.Request, authorize func() bool) io.Reader {
	return &uploadStream{r.Body, flow{ctx: r.Context(), deadline: http.NewResponseController(w).SetReadDeadline, authorize: authorize, stop: time.Now().Add(sessionMax)}}
}

type downloadStream struct {
	io.Writer
	flow
	started bool
}

func (s *downloadStream) Write(p []byte) (int, error) {
	if e := s.allow(); e != nil {
		return 0, e
	}
	s.started = true
	return s.Writer.Write(p)
}
func downloadBody(w http.ResponseWriter, r *http.Request, authorize func() bool) *downloadStream {
	return &downloadStream{Writer: w, flow: flow{ctx: r.Context(), deadline: http.NewResponseController(w).SetWriteDeadline, authorize: authorize, stop: time.Now().Add(sessionMax)}}
}

type responseStream struct {
	http.ResponseWriter
	dst *downloadStream
}

func (s *responseStream) Write(p []byte) (int, error) { return s.dst.Write(p) }
