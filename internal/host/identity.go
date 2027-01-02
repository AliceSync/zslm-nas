package host

import (
	"context"
	"errors"
	"slices"
)

// WritableState follows the Linux MD array_state interface. An unknown,
// suspended or write-pending array should not be selected for writable I/O.
// read-auto transitions to clean on the first write with internal metadata.
func (a Array) WritableState() bool {
	switch a.State {
	case "read-auto", "clean", "active", "active-idle":
		return true
	}
	return false
}

// OnlineState describes an already mounted array only. A pending MD write
// may briefly wait for metadata. It is not permission to start new mounts.
func (a Array) OnlineState() bool {
	return a.WritableState() || a.State == "write-pending"
}

var errIdentity = errors.New("阵列物理成员的序列号、WWN 或几何信息与记录不符，请停写并核对硬件与备份")

// MemberStatus is an inventory snapshot in the order of Volume.Disks.
// It is not part of a saved record, and it never authorizes a mount.
type MemberStatus struct {
	State   string `json:"state"`
	Current string `json:"current,omitempty"`
}

func overlaps(old, d Disk) bool {
	return old.WWN != "" && old.WWN == d.WWN || old.Serial != "" && old.Serial == d.Serial
}

func validIdentity(d Disk) bool {
	return (d.WWN != "" || d.Serial != "") && d.Size >= 1<<30 && (d.Sector == 512 || d.Sector == 4096)
}

// resolveMember never falls back to a device name from a previous boot.
// A partial or ambiguous match is useful for excluding media from a new
// array but must not be described as positive identification.
func resolveMember(old Disk, inventory []Disk) (Disk, string) {
	if !validIdentity(old) {
		return Disk{}, "unknown"
	}
	var match *Disk
	for i := range inventory {
		d := &inventory[i]
		if !overlaps(old, *d) {
			continue
		}
		if match != nil {
			return Disk{}, "ambiguous"
		}
		match = d
	}
	if match == nil {
		return Disk{}, "missing"
	}
	d := *match
	if old.DataPartition != d.DataPartition || old.Serial != "" && old.Serial != d.Serial || old.WWN != "" && old.WWN != d.WWN || old.Size != d.Size || old.Sector != d.Sector {
		return Disk{}, "changed"
	}
	if !dataDevice(d) || !deviceNumber.MatchString(d.Device) || !digits.MatchString(d.Sequence) {
		return Disk{}, "unknown"
	}
	for i, other := range inventory {
		if &inventory[i] != match && (other.Name == d.Name || overlaps(d, other) || other.Device == d.Device) {
			return Disk{}, "ambiguous"
		}
	}
	return d, "matched"
}

func resolveMembers(record, inventory []Disk) ([]Disk, []MemberStatus) {
	members := make([]Disk, len(record))
	report := make([]MemberStatus, len(record))
	used := make(map[string]int)
	for i, old := range record {
		d, state := resolveMember(old, inventory)
		if state == "matched" {
			if j, ok := used[d.Name]; ok {
				report[j] = MemberStatus{State: "ambiguous"}
				members[j] = Disk{}
				d, state = Disk{}, "ambiguous"
			} else {
				used[d.Name] = i
			}
		}
		members[i] = d
		report[i] = MemberStatus{State: state, Current: d.Name}
	}
	return members, report
}

// reserveRecorded also covers interrupted array creation and signatures
// that are no longer readable. Check both preview and commit against the
// current on-disk records. Never treat a failed inventory as an empty one.
func reserveRecorded(volumes []Volume, inventory []Disk) error {
	for _, v := range volumes {
		if (len(v.Disks) < 2 && !(len(v.Disks) == 1 && (v.Level == "single" || v.Level == "zfs"))) || len(v.Disks) > 16 {
			return errIdentity
		}
		set := v.Disks
		if v.Replacement != nil {
			if _, e := v.nextSet(); e != nil {
				return e
			}
			set = append(slices.Clone(set), v.Replacement.Disk)
		}
		for _, old := range set {
			if !validIdentity(old) {
				return errIdentity
			}
			for i, d := range inventory {
				if overlaps(old, d) && d.Blocked == "" {
					inventory[i].Blocked = "已登记为 " + v.Name + " 的原始成员"
				}
			}
		}
	}
	return nil
}

func inventoryReply(disks []Disk, arrays []Array, vs []Volume, f *Features) (Reply, error) {
	if err := reserveRecorded(vs, disks); err != nil {
		return Reply{}, err
	}
	for i, d := range disks {
		if d.reclaimKind == "" || d.reclaimKind == "missing-label" {
			continue
		}
		if _, state := resolveMember(d, disks); state != "matched" {
			continue
		}
		disks[i].Resettable = !slices.ContainsFunc(vs, func(v Volume) bool {
			return v.Replacement != nil && overlaps(v.Replacement.Disk, d) || slices.ContainsFunc(v.Disks, func(old Disk) bool { return overlaps(old, d) })
		})
	}
	reports := make(map[string][]MemberStatus, len(vs))
	for _, v := range vs {
		_, reports[v.Name] = resolveMembers(v.Disks, disks)
	}
	return Reply{Disks: disks, Arrays: arrays, Volumes: vs, Members: reports, Features: f, Layouts: availableLayouts(f, len(disks))}, nil
}

// identify makes a bijection between the original hardware and today's MD
// slaves. Linux names, device numbers and diskseq may all change at boot.
// Validating both UUIDs alone cannot distinguish an attached disk clone.
func identify(record []Disk, names []string, inventory []Disk) ([]Disk, error) {
	if len(record) < 2 || len(record) > 16 || len(names) != len(record) {
		return nil, errIdentity
	}
	members, report := resolveMembers(record, inventory)
	for _, m := range report {
		if m.State != "matched" || !slices.Contains(names, m.Current) {
			return nil, errIdentity
		}
	}
	return members, nil
}

func generationUnchanged(disks []Disk) bool {
	for _, d := range disks {
		if !dataDevice(d) || d.DataPartition != "" && !partitionLive(d) || d.Sequence == "" || d.Device == "" || diskField(d.Name, "diskseq") != d.Sequence || diskField(d.Name, "dev") != d.Device {
			return false
		}
	}
	return len(disks) > 0
}

func (m *Machine) currentMembers(ctx context.Context, v Volume, a Array) ([]Disk, error) {
	disks, err := readDisks(ctx, m.r)
	if err != nil {
		return nil, err
	}
	identified, err := identify(v.Disks, a.Disks, disks)
	if err != nil || !generationUnchanged(identified) {
		return nil, errIdentity
	}
	return identified, nil
}
