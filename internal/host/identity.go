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

var errIdentity = errors.New("阵列物理成员的序列号、WWN 或几何信息与记录不符，请停写并核对硬件与备份")

// identify makes a bijection between the original hardware and today's MD
// slaves. Linux names, device numbers and diskseq may all change at boot.
// Validating both UUIDs alone cannot distinguish an attached disk clone.
func identify(record []Disk, names []string, inventory []Disk) ([]Disk, error) {
	if len(record) < 2 || len(record) > 16 || len(names) != len(record) {
		return nil, errIdentity
	}
	members := make([]Disk, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, old := range record {
		if old.WWN == "" && old.Serial == "" || old.Size < 1<<30 || old.Sector != 512 && old.Sector != 4096 {
			return nil, errIdentity
		}
		var match *Disk
		for i := range inventory {
			d := &inventory[i]
			if old.WWN != "" && d.WWN == old.WWN || old.Serial != "" && d.Serial == old.Serial {
				if match != nil || old.Serial != "" && old.Serial != d.Serial || old.WWN != "" && old.WWN != d.WWN || old.Size != d.Size || old.Sector != d.Sector {
					return nil, errIdentity
				}
				match = d
			}
		}
		if match == nil || seen[match.Name] || !driveName.MatchString(match.Name) || !slices.Contains(names, match.Name) || !deviceNumber.MatchString(match.Device) || !digits.MatchString(match.Sequence) {
			return nil, errIdentity
		}
		seen[match.Name] = true
		members = append(members, *match)
	}
	return members, nil
}

func generationUnchanged(disks []Disk) bool {
	for _, d := range disks {
		if !driveName.MatchString(d.Name) || d.Sequence == "" || d.Device == "" || diskField(d.Name, "diskseq") != d.Sequence || diskField(d.Name, "dev") != d.Device {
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
