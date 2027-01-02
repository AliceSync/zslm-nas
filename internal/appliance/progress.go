package appliance

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type Progress struct {
	ID        string    `json:"id,omitempty"`
	Phase     string    `json:"phase,omitempty"`
	Latest    time.Time `json:"latest,omitzero"`
	Worker    string    `json:"worker,omitempty"`
	CPUMillis int64     `json:"cpuMillis,omitempty"`
	Activity  time.Time `json:"activity,omitzero"`
	Current   string    `json:"current,omitempty"`
	Percent   *float64  `json:"percent,omitempty"`
	Bytes     int64     `json:"bytes"`
	Total     int64     `json:"total"`
	Rate      int64     `json:"rate"`
	Packages  int       `json:"packages,omitempty"`
	Route     string    `json:"route,omitempty"`
	Details   []string  `json:"details,omitempty"`
	Stopping  bool      `json:"stopping,omitempty"`
}

const detailLimit = 100

var errStopped = errors.New("管理员已停止本次维护")
var errStopTooLate = errors.New("任务已结束或已更换，请刷新后重试")

// This marker belongs to just one job. A stale web tab can neither stop
// the next job nor specify a service, executable, command or PID.
func (m *Engine) stopJob(ctx context.Context, id string) (Report, error) {
	r, err := m.currentReport(ctx)
	if err != nil {
		return r, err
	}
	if r.BootID != bootID() || r.ID != id || !secure.Hex(id, 16) || r.Status != "queued" && r.Status != "running" {
		return r, errStopTooLate
	}
	if err = secure.Save(m.file("stop-maintenance.json"), id); err != nil {
		return r, err
	}
	r.Stopping = true
	return r, nil
}
func (m *Engine) stoppingJob(id string) bool {
	var requested string
	return secure.Hex(id, 16) && secure.LoadBounded(m.file("stop-maintenance.json"), &requested, 128) == nil && requested == id
}

func (p *Progress) add(line string) {
	if line == "" || p.Current == line {
		return
	}
	now := time.Now().UTC()
	p.Activity = now
	p.Current = line
	if len(p.Details) >= detailLimit {
		p.Details = slices.Clone(p.Details[len(p.Details)-detailLimit+1:])
	}
	p.Details = append(p.Details, now.Format("15:04:05")+"  "+line)
}

func (m *Engine) phase(job *Report, phase, message string) error {
	if m.stoppingJob(job.ID) {
		return errStopped
	}
	job.Phase, job.Message = phase, message
	job.Percent = nil
	job.Worker = ""
	job.Latest = time.Now().UTC()
	job.Rate = 0
	job.add(message)
	return m.report(*job)
}

// Progress is taken from apt's status descriptor and the actual archives
// named in --print-uris. stdout/stderr are separate and never copied
// verbatim into reports. Only bounded, redacted diagnostics are retained.
var (
	sensitive   = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|authorization|credential|api[_-]?key|private.key|cookie|bearer|proxy=|[a-z0-9_-]+:[^ ]+@)`)
	webAddress  = regexp.MustCompile(`(?i)(https?|ftp|file|socks5h?)://\S+`)
	archiveFile = regexp.MustCompile(`^[a-zA-Z0-9_+.~%:-]{3,248}\.deb$`)
)

func aptDetail(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 2048 || sensitive.MatchString(line) {
		return ""
	}
	line = webAddress.ReplaceAllString(line, "[URL]")
	if strings.ContainsAny(line, "@?") {
		return ""
	}
	line = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < ' ' || r >= 127 {
			return ' '
		}
		return r
	}, line)), " ")
	for _, prefix := range []string{"E: ", "W: ", "Err:", "Hit:", "Get:", "Ign:", "Fetched ", "Reading ", "Building ", "Waiting for ", "Could not ", "Failed to ", "Cannot ", "Unable to ", "Temporary failure", "Certificate verification failed", "Connection failed", "Connection timed out", "TLS handshake", "Hash Sum mismatch", "Sub-process ", "Error! ", "dpkg: ", "dpkg-deb: ", "dpkg-divert: ", "Selecting previously ", "Preparing to ", "Unpacking ", "Removing ", "dpkg:", "Setting up ", "Processing triggers ", "update-initramfs: ", "Building initial module", "Building module", "Signing module", "Running depmod", "DKMS: ", "Errors were encountered", "Need to get ", "After this operation ", "Extracting ", "Generating grub", "Found linux image", "Installing ", "Configuring ", "Installed ", "Running dpkg", "Preparing for ", "Package ", "Waiting for cache lock:"} {
		if strings.HasPrefix(line, prefix) {
			return line[:min(len(line), 280)]
		}
	}
	return ""
}

func (p *Progress) statusLine(line string) {
	fields := strings.SplitN(line, ":", 4)
	if len(fields) != 4 || len(fields[1]) > 160 || fields[0] != "pmstatus" && fields[0] != "pmerror" && fields[0] != "dlstatus" {
		return
	}
	// Some APT versions include a multiarch qualifier before the
	// percentage. A colon in the diagnostic must stay part of the message.
	if fields[0] != "dlstatus" && fields[2] != "" && fields[2][0] >= 'a' && fields[2][0] <= 'z' {
		percent, msg, ok := strings.Cut(fields[3], ":")
		if !ok {
			return
		}
		fields[1], fields[2], fields[3] = fields[1]+":"+fields[2], percent, msg
	}
	if fields[1] != "" && (!packageID.MatchString(fields[1]) || sensitive.MatchString(fields[1])) {
		return
	}
	n, e := strconv.ParseFloat(fields[2], 64)
	if e != nil || math.IsNaN(n) || n < 0 || n > 100 {
		return
	}
	if fields[0] == "dlstatus" && p.Total > 0 {
		return
	}
	p.Percent = &n
	msg := aptDetail(fields[3])
	if msg == "" {
		if fields[0] == "dlstatus" {
			return
		}
		msg = "dpkg · " + fields[1]
		if fields[0] == "pmerror" {
			msg = "dpkg 错误 · " + fields[1]
		}
	}
	p.add(msg)
}

// The archive list is for measurement only. It is never fetched or executed
// by the agent. No network input can be used as a path outside the cache.
type archives map[string]int64

func plannedArchives(raw string) archives {
	sizes := archives{}
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "'") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || !archiveFile.MatchString(f[1]) || len(sizes) >= 4096 {
			return nil
		}
		n, e := strconv.ParseInt(f[2], 10, 64)
		if e != nil || n < 1 || n > 1<<40 || sizes[f[1]] != 0 {
			return nil
		}
		sizes[f[1]] = n
	}
	return sizes
}

func (a archives) count(dir string) (int64, int64) {
	var got, total int64
	for file, size := range a {
		total += size
		var have int64
		for _, part := range []string{"", "partial"} {
			if st, e := os.Lstat(filepath.Join(dir, part, file)); e == nil && st.Mode().IsRegular() {
				have = max(have, min(st.Size(), size))
			}
		}
		got += have
	}
	return got, total
}

type progressKey struct{}
type aptProgress struct {
	engine     *Engine
	job        *Report
	archives   archives
	mu         sync.Mutex
	lastSample time.Time
	lastBytes  int64
	group      string
	sampledCPU time.Time
	observed   map[string]bool
}

func (p *aptProgress) line(s string, status bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if status {
		p.job.statusLine(s)
	} else {
		p.job.add(aptDetail(s))
	}
}
func (p *aptProgress) tick(now time.Time, force bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	j := p.job
	changed := p.sampleService(now)
	if j.Phase == "download" && len(p.archives) > 0 {
		previous := j.Bytes
		j.Bytes, j.Total = p.archives.count(p.engine.path("/var/cache/apt/archives"))
		if j.Total > 0 {
			pct := 100 * float64(j.Bytes) / float64(j.Total)
			j.Percent = &pct
		}
		if p.lastSample.IsZero() {
			p.lastSample, p.lastBytes = now, j.Bytes
		} else if elapsed := now.Sub(p.lastSample); elapsed >= time.Second {
			rate := int64(float64(max(j.Bytes-p.lastBytes, 0)) / elapsed.Seconds())
			changed = changed || j.Rate > 0 && rate == 0
			j.Rate = rate
			p.lastSample, p.lastBytes = now, j.Bytes
		}
		if previous != j.Bytes {
			j.Activity = now
		}
	}
	if !force && now.Sub(j.Latest) < 2*time.Second {
		return nil
	}
	if !force && !changed && !j.Activity.After(j.Latest) && now.Sub(j.Latest) < 12*time.Second && j.Rate == 0 {
		return nil
	}
	j.Latest = now.UTC()
	return p.engine.report(*j)
}

type lines struct {
	p       *aptProgress
	tail    []byte
	discard bool
}

func (l *lines) Write(b []byte) (int, error) {
	for _, ch := range b {
		if ch == '\r' || ch == '\n' {
			if !l.discard {
				l.p.line(string(l.tail), false)
			}
			l.tail = l.tail[:0]
			l.discard = false
		} else if !l.discard {
			if len(l.tail) >= 2048 {
				l.discard = true
			} else {
				l.tail = append(l.tail, ch)
			}
		}
	}
	return len(b), nil
}

// We never send a kill signal to dpkg or a package maintainer script.
// Stopping the read-only/download phases terminates our private command
// group. During installation only apt receives SIGINT, then we wait for
// it to return and do not start another batch.
func (p *aptProgress) run(ctx context.Context, c *exec.Cmd, stdout, stderr *sink) (string, error) {
	if p.engine.stoppingJob(p.job.ID) {
		return "", errStopped
	}
	reader, writer, e := os.Pipe()
	if e != nil {
		return "", e
	}
	defer reader.Close()
	c.ExtraFiles = []*os.File{writer}
	if c.Path == dpkg {
		c.Args = append([]string{c.Path, "--status-fd=3"}, c.Args[1:]...)
	} else {
		c.Args = append([]string{c.Path, "-o", "APT::Status-Fd=3", "-o", "Dpkg::Use-Pty=0", "-o", "Dpkg::Progress-Fancy=0"}, c.Args[1:]...)
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Stdout = io.MultiWriter(stdout, &lines{p: p})
	c.Stderr = io.MultiWriter(stderr, &lines{p: p})
	c.WaitDelay = 3 * time.Second
	if e = c.Start(); e != nil {
		writer.Close()
		return "", e
	}
	writer.Close()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 64<<10)
		for scanner.Scan() {
			p.line(scanner.Text(), true)
		}
		_, _ = io.Copy(io.Discard, reader)
	}()
	exited := make(chan error, 1)
	go func() { exited <- c.Wait() }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	done := ctx.Done()
	var reason error
	var sent time.Time
	install := p.job.Phase == "install" || c.Path == dpkg
	stop := func(why error) {
		if reason != nil {
			return
		}
		sent = time.Now()
		reason = why
		done = nil
		p.mu.Lock()
		p.job.Stopping = true
		p.job.Message = "正在停止维护"
		if install {
			p.job.Message = "正在等待 dpkg 安全结束，后续任务已取消"
		}
		p.job.add(p.job.Message)
		p.mu.Unlock()
		if install {
			if c.Path != dpkg {
				_ = c.Process.Signal(os.Interrupt)
			}
		} else {
			_ = syscall.Kill(-c.Process.Pid, syscall.SIGTERM)
		}
		_ = p.tick(time.Now().UTC(), true)
	}
	for {
		select {
		case <-done:
			stop(ctx.Err())
		case <-ticker.C:
			if p.engine.stoppingJob(p.job.ID) {
				stop(errStopped)
			}
			if !sent.IsZero() && !install && time.Since(sent) > 4*time.Second {
				_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
				sent = time.Time{}
			}
			if err := p.tick(time.Now().UTC(), false); err != nil {
				stop(err)
			}
		case e = <-exited:
			_ = reader.SetReadDeadline(time.Now().Add(time.Second))
			<-drained
			if err := p.tick(time.Now().UTC(), true); err != nil {
				return "", err
			}
			if reason != nil {
				return "", reason
			}
			if e != nil {
				tool := "APT"
				if c.Path == dpkg {
					tool = "dpkg"
				}
				msg := fmt.Sprintf("%s 执行失败（退出码 %d）", tool, c.ProcessState.ExitCode())
				if p.job.Current != "" {
					msg += " · " + p.job.Current
				}
				return "", errors.New(msg)
			}
			if stdout.over && (contains(c.Args, "-s") || contains(c.Args, "--print-uris")) {
				return "", errors.New("软件包列表过大")
			}
			return strings.TrimSpace(stdout.buf.String()), nil
		}
	}
}

func (m *Engine) reports() ([]Report, error) {
	var history []Report
	err := secure.LoadBounded(m.file("maintenance-log.json"), &history, 4<<20)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return history, err
}
func (m *Engine) archiveReport(r Report) error {
	history, err := m.reports()
	if err != nil {
		return err
	}
	r.Plan = nil
	r.Pending = nil
	r.Details = slices.Clone(r.Details)
	history = append([]Report{r}, history...)
	return secure.Save(m.file("maintenance-log.json"), history[:min(len(history), 32)])
}
