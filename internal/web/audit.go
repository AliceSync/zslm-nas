package web

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

type Event struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Source string    `json:"source"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	OK     bool      `json:"ok"`
}
type audit struct {
	event  func(Event)
	mu     sync.Mutex
	file   string
	recent []Event
}

func (a *audit) add(ev Event) {
	a.recent = append(a.recent, ev)
	if len(a.recent) > 500 {
		a.recent = a.recent[len(a.recent)-500:]
	}
}
func (a *audit) load() error {
	for _, file := range []string{a.file + ".1", a.file} {
		f, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
			f.Close()
			return os.ErrInvalid
		}
		reader := bufio.NewReaderSize(f, 64<<10)
		skipping := false
		for {
			line, readErr := reader.ReadSlice('\n')
			if errors.Is(readErr, bufio.ErrBufferFull) {
				if !skipping {
					log.Println("oversized audit entry")
				}
				skipping = true
				continue
			}
			if len(line) > 0 && !skipping {
				var ev Event
				if err := json.Unmarshal(line, &ev); err == nil {
					a.add(ev)
				} else {
					log.Println("unreadable audit entry")
				}
			}
			skipping = false
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				f.Close()
				return readErr
			}
		}
		f.Close()
	}
	return nil
}

// Bound even rejected requests before encoding to JSON, including control
// characters that otherwise could expand into six-byte escape sequences.
func auditField(value string, limit int) string {
	var b strings.Builder
	for _, r := range value {
		if limit == 0 {
			b.WriteRune('…')
			break
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029' {
			r = '�'
		}
		b.WriteRune(r)
		limit--
	}
	return b.String()
}

func (a *audit) record(who, source, action, target string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ev := Event{time.Now().UTC(), auditField(who, 64), auditField(source, 64), auditField(action, 96), auditField(target, 4224), ok}
	a.add(ev)
	if a.event != nil {
		defer a.event(ev)
	}
	st, err := os.Lstat(a.file)
	if err == nil && !st.Mode().IsRegular() {
		log.Print("audit: invalid file")
		return
	}
	if err == nil && st.Size() > 8<<20 {
		var e error
		if e = os.Rename(a.file, a.file+".1"); e != nil {
			log.Print("audit rotation: ", e)
		}
	}
	f, e := os.OpenFile(a.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		log.Print("audit: ", e)
		return
	}
	defer f.Close()
	if e = json.NewEncoder(f).Encode(ev); e == nil {
		e = f.Sync()
	}
	if e != nil {
		log.Print("audit: ", e)
	}
}
func (a *audit) list(who string, admin bool, limit int) []Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []Event{}
	for i := len(a.recent) - 1; i >= 0 && len(out) < limit; i-- {
		ev := a.recent[i]
		if admin || ev.User == who {
			out = append(out, ev)
		}
	}
	return out
}
