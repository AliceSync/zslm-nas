package loginguard

import (
	"crypto/rand"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	Width  = 320
	Height = 104
)

type Challenge struct {
	ID       string `json:"id,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Prompt   string `json:"prompt,omitempty"`
	Image    []byte `json:"image,omitempty"`
	Lifetime int    `json:"lifetime,omitempty"`
}

// A question never leaves process memory. The API returns raster pixels,
// instructions and an opaque random ID, with no answer in the response.
type question struct {
	kind, answer, binding string
	x, y                  int
	until                 time.Time
}
type Answer struct {
	ID   string `json:"id"`
	Text string `json:"text,omitempty"`
	X    int    `json:"x,omitempty"`
	Y    int    `json:"y,omitempty"`
}

func choose(n int) int {
	v, e := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if e != nil {
		panic(e)
	}
	return int(v.Int64())
}
func (g *Guard) put(q question) (string, error) {
	now := g.now()
	if len(g.pending) >= 1024 {
		for k, v := range g.pending {
			if !now.Before(v.until) {
				delete(g.pending, k)
			}
		}
		if len(g.pending) >= 1024 {
			return "", ErrBusy
		}
	}
	id := secure.Random(20)
	q.until = now.Add(2 * time.Minute)
	g.pending[id] = q
	return id, nil
}

func (g *Guard) NewChallenge(src, binding string) (Challenge, error) {
	g.mu.Lock()
	if err := g.check(src, true); err != nil {
		g.mu.Unlock()
		return Challenge{}, err
	}
	if !g.config.Captcha {
		g.mu.Unlock()
		return Challenge{}, nil
	}
	kind := g.config.Kinds[choose(len(g.config.Kinds))]
	rev := g.revision
	g.mu.Unlock()
	select {
	case g.render <- struct{}{}:
		defer func() { <-g.render }()
	default:
		return Challenge{}, ErrBusy
	}
	q := question{kind: kind, binding: src + "|" + binding}
	image, prompt, err := q.draw()
	if err != nil {
		return Challenge{}, ErrBusy
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if rev != g.revision {
		return Challenge{}, ErrCaptcha
	}
	id, e := g.put(q)
	if e != nil {
		return Challenge{}, e
	}
	return Challenge{ID: id, Kind: kind, Prompt: prompt, Image: image, Lifetime: 120}, nil
}

// The second factor receives a one-use continuation, scoped to the same
// user, source, session scope and account revision. It never authenticates
// the password or OTP, both of which are still checked on the server.
func (g *Guard) Continue(src, binding, user string, rev uint64) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.config.Captcha {
		return "", nil
	}
	return g.put(question{kind: "otp", binding: src + "|" + binding, answer: user + "|" + strconv.FormatUint(rev, 10)})
}
func (g *Guard) Verify(src, binding, user string, rev uint64, otp bool, in Answer) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.check(src, true); err != nil {
		return err
	}
	if !g.config.Captcha {
		return nil
	}
	q, ok := g.pending[in.ID]
	if !ok || q.binding != src+"|"+binding {
		return ErrCaptcha
	}
	delete(g.pending, in.ID)
	if !g.now().Before(q.until) {
		return ErrCaptcha
	}
	good := false
	switch q.kind {
	case "otp":
		good = otp && secure.Same(q.answer, user+"|"+strconv.FormatUint(rev, 10))
	case "slider":
		good = in.X >= 0 && in.X < Width && abs(q.x-in.X) <= 6
	case "click":
		if in.X >= 0 && in.X < Width && in.Y >= 0 && in.Y < Height {
			dx, dy := q.x-in.X, q.y-in.Y
			good = dx*dx+dy*dy <= 22*22
		}
	case "recognize", "math":
		good = len(in.Text) <= 16 && secure.Same(q.answer, strings.TrimSpace(in.Text))
	}
	if !good {
		return ErrCaptcha
	}
	return nil
}
func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
