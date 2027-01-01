package v2

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxFile    = 256 << 10
	MaxMessage = 2 << 20
	MaxRows    = 256
)

var ErrMessage = errors.New("GNAPP v2 消息不符合运行协议")
var event = regexp.MustCompile("^[a-z][a-z0-9_-]{0,31}$")

// All arrays and bytes are scoped to this request. No system paths, login
// tokens or ambient network credentials are provided to an executable.
type Request struct {
	Action   string  `json:"action"`
	Input    string  `json:"input,omitempty"`
	Item     string  `json:"item,omitempty"`
	Config   []byte  `json:"config,omitempty"`
	Files    []File  `json:"files,omitempty"`
	More     bool    `json:"more,omitempty"`
	Selected string  `json:"selected,omitempty"`
	Content  []byte  `json:"content,omitempty"`
	Result   *Result `json:"result,omitempty"`
}
type File struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Directory bool   `json:"directory"`
	Modified  int64  `json:"modified"`
}
type Result struct {
	Status  int    `json:"status"`
	Content []byte `json:"content"`
}
type Button struct {
	Action string `json:"action"`
	Label  string `json:"label"`
}
type Row struct {
	Title   string   `json:"title"`
	Text    string   `json:"text,omitempty"`
	Item    string   `json:"item,omitempty"`
	Buttons []Button `json:"buttons,omitempty"`
}
type Network struct {
	URL    string `json:"url"`
	Method string `json:"method"`
	Body   []byte `json:"body,omitempty"`
}
type Write struct {
	Operation string `json:"operation"`
	Name      string `json:"name"`
	Content   []byte `json:"content,omitempty"`
}
type Page struct {
	Title       string   `json:"title"`
	Text        string   `json:"text,omitempty"`
	Buttons     []Button `json:"buttons,omitempty"`
	Rows        []Row    `json:"rows,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Config      []byte   `json:"config,omitempty"`
	Save        bool     `json:"save,omitempty"`
	Notify      bool     `json:"notify,omitempty"`
	Write       *Write   `json:"write,omitempty"`
	Network     *Network `json:"network,omitempty"`
}

func plain(s string, n int) bool {
	return len(s) <= n && utf8.ValidString(s) && !strings.ContainsFunc(s, func(c rune) bool {
		return unicode.Is(unicode.Bidi_Control, c) || unicode.IsControl(c) && c != '\t' && c != '\n' && c != '\r'
	})
}
func leaf(name string) bool {
	return validText(name, 240) && !strings.ContainsAny(name, `/\`) && name != "." && name != ".."
}
func Action(s string) bool { return event.MatchString(s) && s != "health" && s != "tick" }
func (r Request) Valid() bool {
	if !event.MatchString(r.Action) || len(r.Config) > MaxConfig || !plain(r.Input, 8192) || !plain(r.Item, 256) || len(r.Content) > MaxFile || len(r.Files) > MaxRows || r.Selected != "" && !leaf(r.Selected) || r.Result != nil && len(r.Result.Content) > MaxFile {
		return false
	}
	for _, v := range r.Files {
		if !leaf(v.Name) || v.Size < 0 {
			return false
		}
	}
	return true
}
func buttons(list []Button) bool {
	if len(list) > 6 {
		return false
	}
	for _, b := range list {
		if !Action(b.Action) || !validText(b.Label, 60) {
			return false
		}
	}
	return true
}
func (p Page) Valid() bool {
	if !validText(p.Title, 180) || !plain(p.Text, 12288) || !plain(p.Placeholder, 160) || !buttons(p.Buttons) || len(p.Rows) > MaxRows || len(p.Config) > MaxConfig || !p.Save && len(p.Config) > 0 {
		return false
	}
	for _, v := range p.Rows {
		if !validText(v.Title, 280) || !plain(v.Text, 4096) || !plain(v.Item, 256) || !buttons(v.Buttons) {
			return false
		}
	}
	if w := p.Write; w != nil {
		if !leaf(w.Name) || len(w.Content) > MaxFile || w.Operation != "create" && w.Operation != "modify" && w.Operation != "trash" || w.Operation == "trash" && len(w.Content) > 0 {
			return false
		}
	}
	if n := p.Network; n != nil {
		if !validText(n.URL, 2048) || len(n.Body) > 64<<10 || n.Method != "GET" && n.Method != "POST" && n.Method != "TCP" || n.Method == "GET" && len(n.Body) > 0 || p.Write != nil || p.Save || p.Notify {
			return false
		}
	}
	return true
}
func parse(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > MaxMessage || !utf8.Valid(data) || d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return ErrMessage
	}
	return nil
}
func DecodePage(b []byte) (Page, error) {
	var p Page
	if parse(b, &p) != nil || !p.Valid() {
		return Page{}, ErrMessage
	}
	return p, nil
}

// Serve handles exactly one isolated event. The broker starts a new process
// per event so memory cannot cross user, version or authorization boundaries.
func Serve(handle func(Request) Page) error {
	if os.Geteuid() == 0 || os.Getenv("GNAPP_ABI") != Entry {
		return os.ErrPermission
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, MaxMessage+1))
	var r Request
	if err != nil || parse(b, &r) != nil || !r.Valid() {
		return ErrMessage
	}
	p := Page{Title: "ready"}
	if r.Action != "health" {
		p = handle(r)
	}
	if !p.Valid() {
		return ErrMessage
	}
	reply, err := json.Marshal(p)
	if err != nil || len(reply) > MaxMessage {
		return ErrMessage
	}
	_, err = os.Stdout.Write(reply)
	return err
}
