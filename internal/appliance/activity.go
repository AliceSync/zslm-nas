package appliance

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DKMS and initramfs can spend minutes inside one dpkg status step.
// Read only the maintenance service's own unified cgroup. Never expose
// command lines, the process list, arbitrary names or environment variables.
func (m *Engine) maintenanceGroup() string {
	b, err := os.ReadFile(m.path("/proc/self/cgroup"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		group, ok := strings.CutPrefix(line, "0::")
		if !ok || !filepath.IsAbs(group) || filepath.Clean(group) != group {
			continue
		}
		switch filepath.Base(group) {
		case manualUnit, "zslm-nas-maintain@daily.service":
			return m.path(filepath.Join("/sys/fs/cgroup", group))
		}
	}
	return ""
}

func (m *Engine) worker(group string) string {
	f, err := os.Open(filepath.Join(group, "cgroup.procs"))
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil {
		return ""
	}
	var unpack, build bool
	for i, pid := range strings.Fields(string(b)) {
		if i >= 96 {
			break
		}
		if n, err := strconv.ParseUint(pid, 10, 32); err != nil || n == 0 {
			continue
		}
		name, err := os.ReadFile(m.path("/proc/" + pid + "/comm"))
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(name)) {
		case "dkms":
			return "dkms"
		case "update-initramf", "mkinitramfs":
			return "initramfs"
		case "gcc", "cc1", "cc1plus", "make", "ld.bfd":
			build = true
		case "dpkg", "dpkg-deb":
			unpack = true
		}
	}
	if build {
		return "build"
	}
	if unpack {
		return "dpkg"
	}
	return ""
}

// A growing CPU counter is evidence of activity, never a completion ratio.
// A slow or unavailable procfs metric must not affect the maintenance job.
func (p *aptProgress) sampleService(now time.Time) bool {
	if p.group == "" || now.Sub(p.sampledCPU) < 4*time.Second {
		return false
	}
	p.sampledCPU = now
	j := p.job
	prev := j.Worker
	j.Worker = ""
	if j.Phase == "install" {
		j.Worker = p.engine.worker(p.group)
	}
	b, err := os.ReadFile(filepath.Join(p.group, "cpu.stat"))
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			raw, ok := strings.CutPrefix(line, "usage_usec ")
			if !ok {
				continue
			}
			if v, e := strconv.ParseInt(raw, 10, 64); e == nil && v >= 0 {
				ms := v / 1000
				if ms-j.CPUMillis >= 150 {
					j.Activity = now
				}
				j.CPUMillis = ms
			}
			break
		}
	}
	if j.Worker != "" && !p.observed[j.Worker] {
		if p.observed == nil {
			p.observed = map[string]bool{}
		}
		p.observed[j.Worker] = true
		j.add(map[string]string{
			"dpkg":      "dpkg 正在解包或配置软件包",
			"dkms":      "DKMS 正在处理内核模块",
			"build":     "正在编译或链接程序",
			"initramfs": "正在生成系统启动文件",
		}[j.Worker])
	}
	return prev != j.Worker
}
