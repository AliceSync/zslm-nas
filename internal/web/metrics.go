package web

import (
	"context"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type sample struct {
	Load   float64 `json:"load"`
	Time   int64   `json:"time"`
	CPU    float64 `json:"cpu"`
	RAM    uint64  `json:"ram"`
	Used   uint64  `json:"used"`
	Rx     uint64  `json:"rx"`
	Tx     uint64  `json:"tx"`
	Uptime uint64  `json:"uptime"`
}
type metrics struct {
	mu       sync.RWMutex
	history  []sample
	previous counters
	hostname string
	system   string
	cores    int
	demo     bool
	start    time.Time
}
type counters struct {
	at                  time.Time
	total, idle, rx, tx uint64
}

func proc(file string) string { b, _ := os.ReadFile(file); return string(b) }
func number(n string) uint64  { v, _ := strconv.ParseUint(n, 10, 64); return v }
func (m *metrics) init(demo bool) {
	m.demo = demo
	m.start = time.Now()
	if demo {
		m.hostname = "zslm-nas"
		m.system = "Debian 13"
		m.cores = 8
		for i := 59; i >= 0; i-- {
			m.tick(time.Now().Add(time.Duration(-i) * 2 * time.Second))
		}
		return
	}
	m.hostname, _ = os.Hostname()
	m.cores = runtime.NumCPU()
	m.system = "Linux"
	for _, line := range strings.Split(proc("/etc/os-release"), "\n") {
		if name, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			m.system = strings.Trim(name, "\"")
		}
	}
	m.tick(time.Now())
}
func (m *metrics) tick(now time.Time) {
	v := sample{Time: now.Unix()}
	if m.demo {
		secs := now.Sub(m.start).Seconds()
		f := secs / 4
		v.Uptime = uint64(691920 + secs)
		v.CPU = math.Round(18 + 5*math.Sin(f) + 7*math.Cos(f/3) + 2*math.Sin(f*5))
		v.Load = math.Round(100*(0.62+0.12*math.Cos(f))) / 100
		v.RAM = 16 << 30
		v.Used = uint64(6.2*math.Pow(2, 30) + math.Cos(f)*1e8)
		v.Rx = uint64((20 + 6*math.Sin(f) + 8*math.Cos(f/2) + 5*math.Cos(f*2)) * 1048576)
		v.Tx = uint64((8 + 2*math.Sin(f*2) + 3*math.Cos(f/4) + 1.6*math.Cos(f*3)) * 1048576)
	} else {
		c := counters{at: now}
		first, _, _ := strings.Cut(proc("/proc/stat"), "\n")
		vals := strings.Fields(first)
		if len(vals) > 5 {
			for i := 1; i < len(vals) && i <= 8; i++ {
				c.total += number(vals[i])
			}
			c.idle = number(vals[4]) + number(vals[5])
		}
		for _, line := range strings.Split(proc("/proc/net/dev"), "\n") {
			name, rest, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(name) == "lo" {
				continue
			}
			v := strings.Fields(rest)
			if len(v) >= 9 {
				c.rx += number(v[0])
				c.tx += number(v[8])
			}
		}
		prev := m.previous
		if !prev.at.IsZero() {
			dt := c.at.Sub(prev.at).Seconds()
			if dt > 0 && c.rx >= prev.rx && c.tx >= prev.tx {
				v.Rx = uint64(float64(c.rx-prev.rx) / dt)
				v.Tx = uint64(float64(c.tx-prev.tx) / dt)
			}
			if c.total > prev.total && c.idle >= prev.idle && c.total-prev.total >= c.idle-prev.idle {
				v.CPU = math.Round(1000*(1-float64(c.idle-prev.idle)/float64(c.total-prev.total))) / 10
			}
		}
		m.previous = c
		for _, line := range strings.Split(proc("/proc/meminfo"), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if f[0] == "MemTotal:" {
				v.RAM = number(f[1]) << 10
			}
			if f[0] == "MemAvailable:" && number(f[1])<<10 <= v.RAM {
				v.Used = v.RAM - (number(f[1]) << 10)
			}
		}
		load, _, _ := strings.Cut(proc("/proc/loadavg"), " ")
		if value, e := strconv.ParseFloat(load, 64); e == nil && value >= 0 && !math.IsInf(value, 0) {
			v.Load = value
		}
		secs, _, _ := strings.Cut(proc("/proc/uptime"), ".")
		v.Uptime = number(secs)
	}
	m.mu.Lock()
	m.history = append(m.history, v)
	if len(m.history) > 60 {
		m.history = m.history[len(m.history)-60:]
	}
	m.mu.Unlock()
}
func (m *metrics) series() []sample {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]sample(nil), m.history...)
}
func (s *Server) monitor(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	i := 0
	var observed int64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.metrics.tick(now)
			i++
			if i%5 == 0 {
				s.sweep()
			}
			next := observed
			if s.volumeRevision != nil {
				next = s.volumeRevision()
			}
			if next != observed || i%15 == 0 {
				observed = next
				s.refreshHomes()
			}
		}
	}
}

func (s *Server) refreshHomes() {
	if err := s.files.RefreshHomes(); err != nil {
		s.audit.system("storage", "初始化个人目录", err.Error(), "", false)
	}
}
