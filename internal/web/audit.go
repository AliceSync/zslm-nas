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

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Event struct {
	Stopped bool      `json:"stopped,omitempty"`
	System  bool      `json:"system,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	JobID   string    `json:"jobId,omitempty"`
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Source  string    `json:"source"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	OK      bool      `json:"ok"`
}
type audit struct {
	event  func(Event)
	mu     sync.Mutex
	file   string
	recent []Event
}

func (a *audit) add(ev Event) {
	a.recent = append(a.recent, ev)
	if len(a.recent) > 2048 {
		a.recent = a.recent[len(a.recent)-2048:]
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
	a.write(Event{User: who, Source: source, Action: action, Target: target, OK: ok})
}

func (a *audit) result(who, source, action, target string, err error) {
	a.operation(who, source, action, target, "", err)
}
func (a *audit) operation(who, source, action, target, job string, err error) {
	ev := Event{User: who, Source: source, Action: action, Target: target, JobID: job, OK: err == nil}
	if err != nil {
		_, text := status(err)
		if errors.Is(err, errAuth) {
			text = "身份验证未通过，操作未执行"
		}
		ev.Detail = secure.Diagnostic(text)
	}
	a.write(ev)
}
func (a *audit) system(component, action, detail, job string, ok bool) {
	a.write(Event{System: true, User: "system", Source: component, Action: action, Detail: secure.Diagnostic(detail), JobID: job, OK: ok})
}
func (a *audit) write(ev Event) {
	a.mu.Lock()
	// Finish and close the audit file before entering the independent inbox.
	// A slow inbox must not block readers or subsequent journal writes.
	defer func() {
		a.mu.Unlock()
		if a.event != nil && !ev.System {
			a.event(ev)
		}
	}()
	ev.Time = time.Now().UTC()
	ev.User = auditField(ev.User, 64)
	ev.Source = auditField(ev.Source, 64)
	ev.Action = auditField(ev.Action, 96)
	ev.Target = auditField(ev.Target, 4224)
	ev.Detail = auditField(ev.Detail, 1024)
	if !secure.Hex(ev.JobID, 16) {
		ev.JobID = ""
	}
	a.add(ev)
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
		if admin || ev.User == who && !ev.System {
			if !admin {
				ev.Detail = ""
				ev.JobID = ""
			}
			out = append(out, ev)
		}
	}
	return out
}

func (a *audit) logbook(who string, admin, system bool) []Event {
	events := a.list(who, admin, 2048)
	rows := make([]Event, 0, len(events))
	for _, ev := range events {
		if !system && ev.System {
			continue
		}
		if system && !ev.System && ev.OK {
			kind, _, _ := strings.Cut(ev.Action, " · ")
			switch kind {
			case "主机", "系统", "安装虚拟机", "网页端口", "网络诊断", "远程访问", "AutoTask", "存储工具扫描", "存储工具", "权限", "设置 DLNA", "停用 DLNA", "共享协议", "SFTP 授权", "登录自动封禁",
				"WebDAV PUT", "WebDAV MKCOL", "WebDAV MOVE", "WebDAV COPY", "WebDAV DELETE", "SFTP 新增文件", "SFTP 新建目录", "SFTP 登录":
			default:
				continue
			}
		}
		rows = append(rows, ev)
	}
	return rows
}
