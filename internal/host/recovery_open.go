package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// After a restart a protected pool can be completely absent from the
// kernel. Re-open only the registered set, by exact ID and without publishing
// a mount. Do not scan other disks, force assembly, roll back or clear labels.
func (m *Machine) openRecovery(ctx context.Context, v Volume) error {
	if !validRecoveryVolume(v) || m.registry.HasMarker(v.Name) {
		return errRebuild
	}
	if _, mounted := mountInfo(filepath.Join(m.volumes, v.Name)); mounted {
		return errRebuild
	}
	p, e := m.probeReplacement(ctx, v)
	if e != nil || p.Step != "open" {
		return errRebuild
	}
	inv, e := readDisks(ctx, m.r)
	if e != nil {
		return e
	}
	expected, e := v.nextSet()
	if e != nil {
		return e
	}
	ds, states := resolveMembers(expected.Disks, inv)
	var members []Disk
	for i, st := range states {
		if st.State == "missing" {
			continue
		}
		if st.State != "matched" || len(ds[i].Mounts) != 0 {
			return errIdentity
		}
		// A crash before adding a new drive leaves it blank. Do not include
		// that blank disk in an assembly or attempt to write to it on boot.
		if v.Replacement != nil && i == v.Replacement.Index && ds[i].Blocked == "" && ds[i].FSType == "" {
			continue
		}
		members = append(members, ds[i])
	}
	if len(members) < len(v.Disks)-1 || !generationUnchanged(members) {
		return errReplacement
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	tx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if m.protected(v.Name) == "" {
		m.protect(tx, v, "已进入维护状态，核验并恢复挂载前不开放文件服务")
		if m.protected(v.Name) == "" {
			return errRebuild
		}
	}
	if isZFS(v.Level) {
		args := []string{"import", "-N", "-o", "cachefile=none"}
		for _, d := range members {
			if !wholeZFS(d) {
				return errIdentity
			}
			args = append(args, "-d", "/dev/"+zfsPartition(d.Name))
		}
		if !generationUnchanged(members) {
			return errIdentity
		}
		if _, e = m.r.run(tx, time.Minute, nil, zpool, append(args, v.UUID)...); e != nil {
			return e
		}
		if id, e := m.readGUID(tx, zpool, poolName(v.Name)); e != nil || id != v.UUID {
			return errIdentity
		}
	} else {
		if e = m.openMD(tx, v, members); e != nil {
			return e
		}
	}
	return nil
}
func (m *Machine) openMD(ctx context.Context, v Volume, members []Disk) error {
	// Enforce the format, exact UUID, array name and width on every device.
	// Mixed event counters can indicate stale members and require examination.
	var devices []string
	var events, id string
	for _, d := range members {
		if !driveName.MatchString(d.Name) || len(d.Mounts) != 0 {
			return errIdentity
		}
		raw, e := m.r.run(ctx, 10*time.Second, nil, mdadm, "--examine", "--export", "/dev/"+d.Name)
		f, parse := probeFields(string(raw))
		if e != nil || parse != nil || !mdOrigin(string(raw), Array{UUID: v.UUID, Level: "raid" + v.Level, Disks: make([]string, len(v.Disks))}, v.Name) || !digits.MatchString(f["MD_EVENTS"]) || events != "" && events != f["MD_EVENTS"] {
			return errors.New("阵列成员的元数据、身份或事件计数不一致，禁止强制组装")
		}
		id, events = f["MD_UUID"], f["MD_EVENTS"]
		devices = append(devices, d.Name)
	}
	if len(devices) < len(v.Disks)-1 || !generationUnchanged(members) {
		return errReplacement
	}
	slices.Sort(devices)
	active := ""
	for _, a := range readArrays() {
		if a.UUID != v.UUID && !slices.ContainsFunc(devices, func(name string) bool { return slices.Contains(a.Disks, name) }) {
			continue
		}
		if active != "" || a.State != "inactive" || !mdName.MatchString(a.Device) || a.UUID != "" && a.UUID != v.UUID || !slices.Equal(a.Disks, devices) || !empty("/sys/class/block/"+a.Device+"/holders") {
			return errRebuild
		}
		active = a.Device
	}
	if active != "" {
		if !generationUnchanged(members) || diskField(active, "md/array_state") != "inactive" {
			return errRebuild
		}
		_, e := m.r.run(ctx, time.Minute, nil, mdadm, "--run", "/dev/"+active)
		return e
	}
	path := "/dev/md/gn_" + v.Name
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return errIdentity
	}
	if strings.ContainsAny(id, "/ \n") || !mdSignature("MD_UUID="+id, v.UUID) {
		return errIdentity
	}
	args := []string{"--assemble", path, "--uuid=" + id, "--run"}
	for _, d := range devices {
		if !empty("/sys/class/block/" + d + "/holders") {
			return errIdentity
		}
		args = append(args, "/dev/"+d)
	}
	if !generationUnchanged(members) {
		return errIdentity
	}
	_, e := m.r.run(ctx, time.Minute, nil, mdadm, args...)
	return e
}
