package gnapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// A request never carries credentials, host paths or unfiltered filesystem handles.
// The broker persists Data separately per user and package ID. Content is sent
// only for a single file explicitly selected by the caller.
type Request struct {
	Config   []byte  `json:"config,omitempty"`
	App      string  `json:"app"`
	User     string  `json:"user"`
	Action   string  `json:"action"`
	Input    string  `json:"input,omitempty"`
	Item     string  `json:"item,omitempty"`
	More     bool    `json:"more,omitempty"`
	Files    []Entry `json:"files,omitempty"`
	Selected string  `json:"selected,omitempty"`
	Content  []byte  `json:"content,omitempty"`
	Data     []byte  `json:"data,omitempty"`
}
type Entry struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified,omitempty"`
	Dir      bool   `json:"dir"`
}

// Page is a declarative view. The desktop never executes scripts or renders
// markup from a third party. Saving an empty slice clears that user's data.
type Page struct {
	Config     []byte `json:"config,omitempty"`
	SaveConfig bool   `json:"saveConfig,omitempty"`
	// Notify requests a system-authored completion notice to this user.
	// No message text, destination or delivery credential comes from the app.
	Notify  bool     `json:"notify,omitempty"`
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Hint    string   `json:"hint,omitempty"`
	Actions []Button `json:"actions,omitempty"`
	Rows    []Row    `json:"rows,omitempty"`
	Save    bool     `json:"save,omitempty"`
	Data    []byte   `json:"data,omitempty"`
	Export  []byte   `json:"export,omitempty"`
	Error   string   `json:"error,omitempty"`
}
type Row struct {
	// Media references a file name from this request's listing. Only the
	// trusted player resolves it, and only after the user chooses playback.
	Media string `json:"media,omitempty"`
	// Percent displays a bounded usage bar. Nil hides the bar.
	Percent *int     `json:"percent,omitempty"`
	ID      string   `json:"id,omitempty"`
	Title   string   `json:"title"`
	Body    string   `json:"body,omitempty"`
	Actions []Button `json:"actions,omitempty"`
}
type Button struct {
	Action string `json:"action"`
	Label  string `json:"label"`
}
type Handler func(Request) Page

const (
	MaxConfig  = 16 << 10
	MaxState   = 128 << 10
	MaxInput   = 4096
	MaxFile    = 256 << 10
	MaxMessage = 1024 << 10
)

var action = regexp.MustCompile("^[a-z][a-z0-9_-]{0,29}$")
var ErrResponse = errors.New("应用消息无效或超过大小限制")

func valid(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c != '\n' && c != '\r' && c != '\t' && (unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c)) {
			return false
		}
	}
	return true
}
func (r Request) Validate() error {
	if !ID.MatchString(r.App) || !action.MatchString(r.Action) || !valid(r.User, 31) || !valid(r.Input, MaxInput) || !valid(r.Item, 256) || !valid(r.Selected, 240) || len(r.Files) > 256 || len(r.Content) > MaxFile || len(r.Config) > MaxConfig || len(r.Data) > MaxState {
		return ErrResponse
	}
	for _, f := range r.Files {
		if !valid(f.Name, 240) || f.Size < 0 {
			return ErrResponse
		}
	}
	return nil
}
func buttons(b []Button) bool {
	if len(b) > 5 {
		return false
	}
	for _, a := range b {
		if !action.MatchString(a.Action) || a.Action == "ping" || a.Action == "tick" || !safe(a.Label, 48) {
			return false
		}
	}
	return true
}
func (p Page) Validate() error {
	if !valid(p.Title, 160) || !valid(p.Error, 512) || !valid(p.Summary, 4096) || !valid(p.Hint, 180) || !buttons(p.Actions) || len(p.Config) > MaxConfig || len(p.Data) > MaxState || len(p.Export) > MaxFile || len(p.Rows) > 256 {
		return ErrResponse
	}
	for _, row := range p.Rows {
		if row.Percent != nil && (*row.Percent < 0 || *row.Percent > 100) || !valid(row.Media, 240) || strings.ContainsAny(row.Media, "/\\") || row.Media == "." || row.Media == ".." {
			return ErrResponse
		}
		if !valid(row.ID, 256) || !valid(row.Title, 256) || !valid(row.Body, 8192) || !buttons(row.Actions) {
			return ErrResponse
		}
	}
	b, e := json.Marshal(p)
	if e != nil || len(b) > MaxMessage-1 {
		return ErrResponse
	}
	return nil
}
func serveConn(c net.Conn, h Handler) {
	defer c.Close()
	defer func() { _ = recover() }()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	var r Request
	if json.NewDecoder(io.LimitReader(c, MaxMessage)).Decode(&r) != nil || r.Validate() != nil {
		return
	}
	var p Page
	if r.Action == "ping" {
		p.Title = "ready"
	} else {
		p = h(r)
	}
	if p.Validate() != nil {
		p = Page{Error: ErrResponse.Error()}
	}
	json.NewEncoder(c).Encode(p)
}

// Serve consumes a single systemd-provided Unix listener. The kernel namespace
// has no external network. Idle instances leave the socket to the supervisor.
func Serve(h Handler) error {
	if os.Geteuid() == 0 || os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return errors.New("需要由 作死Nas 应用管理器启动")
	}
	f := os.NewFile(3, "gnapp")
	if f == nil {
		return ErrResponse
	}
	lis, e := net.FileListener(f)
	f.Close()
	if e != nil {
		return e
	}
	defer lis.Close()
	u, ok := lis.(*net.UnixListener)
	if !ok {
		return ErrResponse
	}
	for {
		u.SetDeadline(time.Now().Add(3 * time.Minute))
		c, e := u.Accept()
		if e != nil {
			if errors.Is(e, os.ErrDeadlineExceeded) {
				return nil
			}
			return e
		}
		serveConn(c, h)
	}
}

// Call connects to a root-owned socket created by systemd inside a protected
// runtime directory. Apply a strict byte and time budget to untrusted replies.
func Call(ctx context.Context, socket string, r Request) (Page, error) {
	var p Page
	if r.Validate() != nil {
		return p, ErrResponse
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) >= MaxMessage {
		return p, ErrResponse
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, e := new(net.Dialer).DialContext(ctx, "unix", socket)
	if e != nil {
		return p, e
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	done := context.AfterFunc(ctx, func() { c.Close() })
	defer done()
	if _, e = io.Copy(c, bytes.NewReader(append(b, '\n'))); e != nil {
		return p, e
	}
	if e = c.(*net.UnixConn).CloseWrite(); e != nil {
		return p, e
	}
	b, e = io.ReadAll(io.LimitReader(c, MaxMessage+1))
	if e != nil || len(b) > MaxMessage || json.Unmarshal(b, &p) != nil || p.Validate() != nil {
		return Page{}, ErrResponse
	}
	return p, nil
}
