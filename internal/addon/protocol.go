package addon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const (
	EnvelopeLimit = 12 << 20
	replyLimit    = 16 << 20
	bundleLimit   = 1 << 20
)

var (
	ErrRequest     = errors.New("AutoTask 不支持此操作或数据超出限制")
	ErrUnavailable = errors.New("AutoTask 未就绪，请检查组件状态和日志")
	ErrBusy        = errors.New("AutoTask 正忙，请稍后重试")
)

type Request struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	ETag   string `json:"etag,omitempty"`
	Body   string `json:"body,omitempty"`
}
type Response struct {
	Status int             `json:"status"`
	ETag   string          `json:"etag,omitempty"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// Exact methods and paths only. Never expose provider login, permission
// changes, arbitrary URLs, cookies, headers or a generic loopback proxy.
var routes = map[string]bool{
	"GET /api/state": true, "GET /api/inbox": true,
	"PUT /api/settings": true, "PUT /api/limits": true,
	"POST /api/notifications/test": true, "POST /api/pause": true,
	"POST /api/check": true, "POST /api/preview-signing": true,
	"POST /api/preview": true, "POST /api/preview-items": true,
	"POST /api/inbox/read": true, "DELETE /api/inbox": true,
	"POST /api/capture": true, "POST /api/definition": true,
	"POST /api/tasks": true, "POST /api/events": true,
	"GET /api/tasks/:id": true, "GET /api/tasks/:id/export": true,
	"PUT /api/tasks/:id": true, "DELETE /api/tasks/:id": true,
	"DELETE /api/tasks/:id/checkpoint": true, "POST /api/tasks/:id/enabled": true,
	"POST /api/tasks/:id/preview": true, "POST /api/tasks/:id/run": true,
	"GET /api/runs/:id": true, "POST /api/runs/:id/verify": true,
	"POST /api/runs/:id/cancel": true, "PUT /api/secrets/:key": true,
	"DELETE /api/secrets/:key": true,
}
var (
	recordID  = regexp.MustCompile(`^[A-Z2-7]{26}$`)
	secretKey = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,47}$`)
)

func validTag(tag string) bool {
	return tag == "" || len(tag) == 66 && tag[0] == '"' && tag[65] == '"' && secure.Hex(tag[1:65], 32)
}

// Route also provides a redacted audit label without record IDs, secret
// names, search terms or submitted task contents.
func (v Request) Route() (string, error) {
	if len(v.Path) > 4096 || len(v.Method) > 6 || !strings.HasPrefix(v.Path, "/api/") || strings.ContainsAny(v.Path, "#\n\r\t\\ ") || !utf8.ValidString(v.Path) {
		return "", ErrRequest
	}
	p, query, has := strings.Cut(v.Path, "?")
	if has {
		if p != "/api/inbox" || v.Method != "GET" || query == "" {
			return "", ErrRequest
		}
		fields, e := url.ParseQuery(query)
		if e != nil || len(fields) == 0 {
			return "", ErrRequest
		}
		for k, a := range fields {
			if (k != "page" && k != "q" && k != "task" && k != "unread") || len(a) != 1 || strings.ContainsAny(a[0], "\x00\r\n") || !utf8.ValidString(a[0]) {
				return "", ErrRequest
			}
		}
	}
	if v.ETag != "" && (p != "/api/state" || !validTag(v.ETag)) {
		return "", ErrRequest
	}
	parts := strings.Split(p, "/")
	if len(parts) > 3 {
		switch parts[2] {
		case "tasks", "runs":
			if !recordID.MatchString(parts[3]) {
				return "", ErrRequest
			}
			parts[3] = ":id"
		case "secrets":
			if !secretKey.MatchString(parts[3]) {
				return "", ErrRequest
			}
			parts[3] = ":key"
		}
	}
	route := v.Method + " " + strings.Join(parts, "/")
	if !routes[route] {
		return "", ErrRequest
	}
	switch {
	case v.Method == "GET":
		if v.Body != "" {
			return "", ErrRequest
		}
	case p == "/api/capture":
		if len(v.Body) == 0 || len(v.Body) > 8<<20 || !utf8.ValidString(v.Body) {
			return "", ErrRequest
		}
	default:
		if len(v.Body) > 2<<20 || !strings.HasPrefix(strings.TrimSpace(v.Body), "{") || !json.Valid([]byte(v.Body)) {
			return "", ErrRequest
		}
	}
	return route, nil
}

func (r Response) valid() bool {
	if !validTag(r.ETag) || len(r.Body) > replyLimit {
		return false
	}
	if r.Status == http.StatusNotModified {
		return len(r.Body) == 0
	}
	return (r.Status >= 200 && r.Status < 300 || r.Status >= 400 && r.Status < 600) && json.Valid(r.Body)
}

func ValidateBundle(data []byte) (Release, error) {
	if len(data) <= bundleLimit {
		h := digest(data)
		for _, v := range Releases() {
			if h == v.UIHash {
				return v, nil
			}
		}
	}
	return Release{}, ErrDigest
}

func peer(ctx context.Context, path string, body io.Reader, limit int64) ([]byte, error) {
	u, e := user.Lookup(Account)
	if e != nil {
		return nil, ErrUnavailable
	}
	uid, e := strconv.Atoi(u.Uid)
	if e != nil || uid <= 0 || uid >= 1000 {
		return nil, ErrUnavailable
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := local.Dial(ctx, Socket)
		if err != nil {
			return nil, err
		}
		if local.PeerUID(c) != uid {
			c.Close()
			return nil, ErrUnavailable
		}
		return c, nil
	}, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8 << 10}
	defer tr.CloseIdleConnections()
	cl := http.Client{Transport: tr, Timeout: 135 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://local/"+path, body)
	if err != nil {
		return nil, ErrRequest
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ErrBusy
	}
	if resp.StatusCode != 200 {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, ErrUnavailable
	}
	return raw, nil
}
func Bundle(ctx context.Context) ([]byte, error) {
	b, e := peer(ctx, "bundle", nil, bundleLimit)
	if e != nil {
		return nil, e
	}
	if _, e = ValidateBundle(b); e != nil {
		return nil, e
	}
	return b, nil
}
func Relay(ctx context.Context, v Request) (Response, error) {
	if _, e := v.Route(); e != nil {
		return Response{}, e
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil || b.Len() > EnvelopeLimit {
		return Response{}, ErrRequest
	}
	data, e := peer(ctx, "request", &b, replyLimit+4096)
	if e != nil {
		return Response{}, e
	}
	var out Response
	if secure.Decode(bytes.NewReader(data), &out) != nil || !out.valid() {
		return Response{}, ErrUnavailable
	}
	return out, nil
}
