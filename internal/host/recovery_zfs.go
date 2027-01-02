package host

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

type zfsLine struct{ name, state string }

// Both representations are produced by the installed OpenZFS tools. Match
// paths to registered disks, but address the failed leaf by numeric GUID.
// Never pass strings parsed as paths from status output into a command.
func recoveryRows(raw, name string, n int) ([]zfsLine, error) {
	if n < 2 || n > 16 {
		return nil, errReplacement
	}
	rows := []zfsLine{}
	config, found, complete, declared := false, false, false, false
	for line := range strings.Lines(raw) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "pool:":
			if found || len(f) != 2 || f[1] != name {
				return nil, errIdentity
			}
			found = true
		case "state:":
			if declared || len(f) != 2 || f[1] != "DEGRADED" {
				return nil, errReplacement
			}
			declared = true
		case "config:":
			if !found || !declared || config || complete {
				return nil, errReplacement
			}
			config = true
		case "errors:":
			if !config || complete || strings.Join(f, " ") != "errors: No known data errors" {
				return nil, errors.New("此 ZFS 池报告数据错误，请先保留故障盘并核对备份")
			}
			complete = true
			config = false
		default:
			if !config || f[0] == "NAME" {
				continue
			}
			if len(f) < 5 || len(rows) >= n+2 {
				return nil, errReplacement
			}
			if len(rows) < 2 || f[1] == "ONLINE" {
				if f[2] != "0" || f[3] != "0" || f[4] != "0" {
					return nil, errReplacement
				}
			}
			if len(rows) < 2 && f[1] != "DEGRADED" {
				return nil, errReplacement
			}
			rows = append(rows, zfsLine{f[0], f[1]})
		}
	}
	if !complete || len(rows) != n+2 {
		return nil, errReplacement
	}
	return rows, nil
}
func failedZFS(v Volume, inv []Disk, paths, guids string) (int, string, []Disk, error) {
	name := poolName(v.Name)
	rows, e := recoveryRows(paths, name, len(v.Disks))
	if e != nil {
		return -1, "", nil, e
	}
	ids, e := recoveryRows(guids, name, len(v.Disks))
	if e != nil {
		return -1, "", nil, e
	}
	if rows[0].name != name || rows[1].name != strings.TrimPrefix(v.Level, "zfs-")+"-0" {
		return -1, "", nil, errIdentity
	}
	ds, states := resolveMembers(v.Disks, inv)
	for _, s := range states {
		if s.State != "matched" && s.State != "missing" {
			return -1, "", nil, errIdentity
		}
	}
	match := func(path string) int {
		for i, d := range ds {
			if states[i].State == "matched" && (path == "/dev/"+d.Name || path == "/dev/"+zfsPartition(d.Name)) {
				return i
			}
		}
		return -1
	}
	var members []Disk
	fault, leaf := "", ""
	seenIDs := map[string]bool{}
	seen := map[int]bool{}
	for i, row := range rows[2:] {
		id := ids[i+2]
		if row.state != id.state || !guid(id.name) || id.name == v.UUID || seenIDs[id.name] {
			return -1, "", nil, errIdentity
		}
		seenIDs[id.name] = true
		if row.state != "ONLINE" {
			if fault != "" || !slices.Contains([]string{"OFFLINE", "FAULTED", "REMOVED", "UNAVAIL", "DEGRADED"}, row.state) {
				return -1, "", nil, errReplacement
			}
			fault, leaf = id.name, row.name
			continue
		}
		index := match(row.name)
		if index < 0 || seen[index] {
			return -1, "", nil, errIdentity
		}
		seen[index] = true
		members = append(members, ds[index])
	}
	if len(members) != len(ds)-1 || fault == "" {
		return -1, "", nil, errReplacement
	}
	for i := range ds {
		if seen[i] {
			continue
		}
		if states[i].State == "matched" && match(leaf) != i || states[i].State == "missing" && match(leaf) != -1 || guid(leaf) && leaf != fault {
			return -1, "", nil, errIdentity
		}
		return i, fault, members, nil
	}
	return -1, "", nil, errReplacement
}

func (m *Machine) probeZFS(ctx context.Context, v Volume, inv []Disk, p *repairProbe) error {
	n := poolName(v.Name)
	pool, e := m.readGUID(ctx, zpool, n)
	if e != nil {
		p.Step = "open"
		p.Detail = "ZFS 池尚未导入。可按原 GUID 导入供诊断，所有数据集保持未挂载。"
		return nil
	}
	if pool != v.UUID {
		return errIdentity
	}
	if fs, e := m.readGUID(ctx, zfs, n); e != nil || fs != v.FSID {
		return errFSID
	}
	if _, e = m.recoveryMount(v, n); e != nil {
		return e
	}
	if e = m.safeDataset(ctx, n); e != nil {
		return e
	}
	raw, e := m.r.run(ctx, 15*time.Second, nil, zpool, "status", "-LP", n)
	if e != nil {
		return e
	}
	scan := scanSummary(string(raw))
	p.Progress = scan
	if strings.Contains(scan, "in progress") || strings.Contains(scan, "paused") || strings.Contains(string(raw), "(resilvering)") {
		p.Step = "working"
		p.Detail = "ZFS 正在重建或检查数据"
		if strings.Contains(scan, "paused") {
			p.Detail = "ZFS 检查已暂停，请核对服务日志"
		}
		return nil
	}
	if strings.Contains(string(raw), "DEGRADED") {
		ids, e := m.r.run(ctx, 15*time.Second, nil, zpool, "status", "-g", n)
		if e != nil {
			return e
		}
		// Do not combine two different topology snapshots.
		again, e := m.r.run(ctx, 15*time.Second, nil, zpool, "status", "-LP", n)
		if e != nil || string(again) != string(raw) {
			return errRebuild
		}
		p.old, p.fault, p.members, e = failedZFS(v, inv, string(raw), string(ids))
		p.Step = "select"
		return e
	}
	next, e := v.nextSet()
	if e != nil {
		return e
	}
	p.members, e = m.resolve(ctx, next)
	if e != nil {
		return e
	}
	if _, e = m.zfsCheck(ctx, next, p.members); e != nil {
		return e
	}
	if e = m.postRebuild(v, p); e != nil {
		return e
	}
	if v.Replacement != nil && p.Step == "ready" && (!strings.HasPrefix(scan, "scrub repaired ") || !strings.Contains(scan, " with 0 errors ")) {
		p.Step = "verify"
		p.Detail = "尚未观察到成功完成的 ZFS scrub，请检查日志后重新执行。"
	}
	return nil
}
