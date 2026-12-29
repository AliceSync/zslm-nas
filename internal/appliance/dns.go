package appliance

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const managedResolvers = "# ZSLM NAS managed DNS v1\nnameserver " + netcfg.StubIP + "\noptions timeout:6 attempts:2\n"
const hostBegin = "# ZSLM NAS managed names begin"
const hostEnd = "# ZSLM NAS managed names end"
const nssLine = "hosts:          files dns  # ZSLM NAS managed DNS v1"

var errExternal = errors.New("网络文件已被其他管理器改写或格式不安全，请先检查 /etc/hosts、nsswitch.conf 与 resolv.conf")

func trustedConfig(path string) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Size() > 1<<20 {
		return nil, errExternal
	}
	return os.ReadFile(path)
}
func (m *Engine) writeHosts(p netcfg.Profile) error {
	path := m.path("/etc/hosts")
	data, e := trustedConfig(path)
	if os.IsNotExist(e) && len(p.Hosts) == 0 {
		return nil
	}
	if e != nil {
		return e
	}
	var out strings.Builder
	seen, inside := false, false
	for line := range strings.SplitAfterSeq(string(data), "\n") {
		text := strings.TrimSpace(line)
		if text == hostBegin {
			if seen {
				return errExternal
			}
			seen = true
			inside = true
			continue
		}
		if text == hostEnd {
			if !inside {
				return errExternal
			}
			inside = false
			continue
		}
		if inside {
			continue
		}
		raw, _, _ := strings.Cut(text, "#")
		fields := strings.Fields(raw)
		for i := 1; i < len(fields); i++ {
			if len(p.Hosts[strings.ToLower(strings.TrimSuffix(fields[i], "."))]) > 0 {
				return errors.New("域名已由 /etc/hosts 管理，请先处理同名记录")
			}
		}
		out.WriteString(line)
	}
	if inside {
		return errExternal
	}
	if len(p.Hosts) > 0 {
		keys := make([]string, 0, len(p.Hosts))
		for k := range p.Hosts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		out.WriteString(hostBegin + "\n")
		for _, k := range keys {
			for _, ip := range p.Hosts[k] {
				out.WriteString(ip + "\t" + k + "\n")
			}
		}
		out.WriteString(hostEnd + "\n")
	}
	if out.String() == string(data) {
		return nil
	}
	return publicFile(path, []byte(out.String()))
}

type resolverBackup struct {
	Link    string
	Content []byte
	NSS     string
}

func (m *Engine) writeDNS(p netcfg.Profile) error {
	if err := m.writeHosts(p); err != nil {
		return err
	}
	file := m.file("resolver-original.json")
	var original resolverBackup
	err := secure.Load(file, &original)
	fresh := os.IsNotExist(err)
	if err != nil && !fresh {
		return err
	}
	if fresh && p.DNS == "" {
		return nil
	}
	path := m.path("/etc/resolv.conf")
	nssPath := m.path("/etc/nsswitch.conf")
	nss, e := trustedConfig(nssPath)
	if e != nil {
		return e
	}
	lines := strings.Split(string(nss), "\n")
	index := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "hosts:") {
			if index != -1 {
				return errExternal
			}
			index = i
		}
	}
	if index == -1 {
		return errExternal
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	var link string
	var data []byte
	if st.Mode()&os.ModeSymlink != 0 {
		if st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errExternal
		}
		link, e = os.Readlink(path)
	} else {
		data, e = trustedConfig(path)
	}
	if e != nil {
		return e
	}
	if fresh {
		if string(data) == managedResolvers || lines[index] == nssLine {
			return errExternal
		}
		original = resolverBackup{link, data, lines[index]}
		if err = secure.Save(file, original); err != nil {
			return err
		}
	} else {
		if lines[index] != nssLine && lines[index] != original.NSS {
			return errExternal
		}
		unchanged := link == original.Link && bytes.Equal(data, original.Content)
		if string(data) != managedResolvers && !unchanged {
			return errExternal
		}
	}
	var desired []byte
	var target string
	if p.DNS != "" {
		desired = []byte(managedResolvers)
		lines[index] = nssLine
	} else {
		desired = original.Content
		target = original.Link
		lines[index] = original.NSS
	}
	// Replace the name itself, never the target of a distribution-managed symlink.
	if target != link || !bytes.Equal(data, desired) {
		temp := filepath.Join(filepath.Dir(path), ".zslm-nas-resolv-"+secure.Random(12))
		if target != "" {
			e = os.Symlink(target, temp)
		} else {
			e = publicFile(temp, desired)
		}
		if e != nil {
			return e
		}
		defer os.Remove(temp)
		if e = os.Rename(temp, path); e != nil {
			return e
		}
	}
	if out := strings.Join(lines, "\n"); out != string(nss) {
		if e = publicFile(nssPath, []byte(out)); e != nil {
			return e
		}
	}
	if p.DNS == "" {
		return os.Remove(file)
	}
	return nil
}
