package appliance

import (
	"context"
	"errors"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// This file is a point-in-time reference, not a trust anchor. Never feed a
// package name obtained here into the update or firmware installation path.
const initialPackages = "/usr/share/doc/zslm-nas/DEBIAN-PACKAGES"

type Inventory struct {
	Managed  map[string]ManagedPackage `json:"managed,omitempty"`
	Kernel   string                    `json:"kernel"`
	Baseline bool                      `json:"baseline"`
	Items    []InstalledPackage        `json:"items"`
}
type InstalledPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Initial string `json:"initial,omitempty"`
}

var (
	packageID      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,159}(:[a-z0-9-]{1,40})?$`)
	packageVersion = regexp.MustCompile(`^[A-Za-z0-9+.~:_-]{1,256}$`)
	errInventory   = errors.New("软件包清单无效、不完整或超限，请检查 dpkg 状态和安装基线")
)

func parseVersions(raw string, live bool) (map[string]string, error) {
	if len(raw) > 1<<20 {
		return nil, errInventory
	}
	out := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if live {
			if len(fields) != 3 {
				return nil, errInventory
			}
			if fields[1] != "installed" {
				continue
			}
		} else if len(fields) != 2 {
			return nil, errInventory
		}
		name, version := fields[0], fields[len(fields)-1]
		if len(out) >= 8192 || out[name] != "" || !packageID.MatchString(name) || !packageVersion.MatchString(version) {
			return nil, errInventory
		}
		out[name] = version
	}
	if len(out) == 0 {
		return nil, errInventory
	}
	return out, nil
}

func (m *Engine) installedPackages(ctx context.Context) (map[string]string, error) {
	raw, e := m.quick(ctx, "/usr/bin/dpkg-query", "-W", "-f=${binary:Package}\\t${db:Status-Status}\\t${Version}\\n")
	if e != nil {
		return nil, e
	}
	return parseVersions(raw, true)
}

func (m *Engine) inventory(ctx context.Context) (*Inventory, error) {
	current, err := m.installedPackages(ctx)
	if err != nil {
		return nil, err
	}
	out := &Inventory{}
	if k, e := os.ReadFile(m.path("/proc/sys/kernel/osrelease")); e == nil {
		out.Kernel = strings.TrimSpace(string(k))
	}
	initial := map[string]string{}
	file := m.path(initialPackages)
	info, e := os.Lstat(file)
	if !errors.Is(e, os.ErrNotExist) {
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 1<<20 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, errInventory
		}
		raw, e := os.ReadFile(file)
		if e != nil {
			return nil, errInventory
		}
		initial, e = parseVersions(string(raw), false)
		if e != nil {
			return nil, e
		}
		out.Baseline = true
	}
	unique := maps.Clone(initial)
	maps.Copy(unique, current)
	for _, name := range slices.Sorted(maps.Keys(unique)) {
		out.Items = append(out.Items, InstalledPackage{name, current[name], initial[name]})
	}
	if e = m.annotateInventory(out); e != nil {
		return nil, e
	}
	return out, nil
}
