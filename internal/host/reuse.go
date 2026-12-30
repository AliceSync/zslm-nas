package host

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// A released device is not a blank one. Keep a root-owned, single-use
// receipt bound to its stable identity and a digest of the same regions
// checked on new media. Never bypass signature or exclusive-open checks.
type releasedDrive struct{ Identity, Sample string }

func (m *Machine) releaseFile(d Disk) string {
	return filepath.Join(m.db, "released-"+driveID(d)+".json")
}
func (m *Machine) releaseProof(d Disk) (string, bool) {
	var p releasedDrive
	if m.db == "" || !validIdentity(d) || secure.LoadBounded(m.releaseFile(d), &p, 1024) != nil || p.Identity != driveID(d) {
		return "", false
	}
	b, e := hex.DecodeString(p.Sample)
	return p.Sample, e == nil && len(b) == 32
}
func (m *Machine) markReusable(disks []Disk) {
	for i, d := range disks {
		if d.Blocked == "" && d.FSType == "" && len(d.Mounts) == 0 {
			_, disks[i].Reusable = m.releaseProof(d)
		}
	}
}
func (m *Machine) consumeReleases(disks []Disk) error {
	for _, d := range disks {
		if err := os.Remove(m.releaseFile(d)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
func (m *Machine) recordRelease(ctx context.Context, d Disk) error {
	if err := noSignatures(ctx, m.r, "/dev/"+d.Name); err != nil {
		return err
	}
	f, err := openDrive(d, syscall.O_EXCL)
	if err != nil {
		return err
	}
	defer f.Close()
	sum, err := sampleDrive(f, d.Size, false)
	if err != nil {
		return err
	}
	if !generationUnchanged([]Disk{d}) {
		return errIdentity
	}
	return secure.Save(m.releaseFile(d), releasedDrive{driveID(d), sum})
}

// OpenZFS whole-disk pools use a GPT with data partition 1 and a
// small reserved partition 9. Other topologies may contain unrelated
// filesystems. They must never be treated as our disposable partition table.
func wholeZFS(d Disk) bool {
	if !driveName.MatchString(d.Name) || !generationUnchanged([]Disk{d}) || !empty("/sys/class/block/"+d.Name+"/holders") {
		return false
	}
	list, e := os.ReadDir("/sys/class/block/" + d.Name)
	if e != nil {
		return false
	}
	var parts []string
	for _, f := range list {
		name := f.Name()
		if !strings.HasPrefix(name, d.Name) || diskField(name, "partition") == "" {
			continue
		}
		if !empty("/sys/class/block/" + name + "/holders") {
			return false
		}
		parts = append(parts, name)
	}
	first := zfsPartition(d.Name)
	return slices.Equal(parts, []string{first, strings.TrimSuffix(first, "1") + "9"})
}

func (m *Machine) clearZFS(ctx context.Context, d Disk) error {
	if !wholeZFS(d) {
		return errIdentity
	}
	p := zfsPartition(d.Name)
	if _, e := m.r.run(ctx, time.Minute, nil, wipefs, "--lock=yes", "--all", "--types", "zfs_member", "/dev/"+p); e != nil {
		return e
	}
	if !wholeZFS(d) {
		return errIdentity
	}
	if err := noSignatures(ctx, m.r, "/dev/"+p); err != nil {
		return err
	}
	if err := noSignatures(ctx, m.r, "/dev/"+strings.TrimSuffix(p, "1")+"9"); err != nil {
		return err
	}
	if !wholeZFS(d) {
		return errIdentity
	}
	// udev can hold the disk temporarily while probing the just-erased
	// data partition. A non-blocking lock can skip a device. Wait within
	// the command deadline, then require a fresh signature probe.
	if _, err := m.r.run(ctx, time.Minute, nil, wipefs, "--lock=yes", "--all", "--types", "gpt,PMBR", "/dev/"+d.Name); err != nil {
		return err
	}
	if !generationUnchanged([]Disk{d}) {
		return errIdentity
	}
	return noSignatures(ctx, m.r, "/dev/"+d.Name)
}
func (m *Machine) releaseMembers(ctx context.Context, disks []Disk) error {
	if available("/usr/bin/udevadm") {
		if _, err := m.r.run(ctx, 20*time.Second, nil, "/usr/bin/udevadm", "settle", "--timeout=15"); err != nil {
			return err
		}
	}
	if !generationUnchanged(disks) {
		return errIdentity
	}
	for _, d := range disks {
		if !empty("/sys/class/block/" + d.Name + "/holders") {
			return errors.New("已卸载的磁盘被其他设备占用")
		}
		if err := m.recordRelease(ctx, d); err != nil {
			return fmt.Errorf("磁盘 %s 释放未完成，已保留记录：%w", d.Name, err)
		}
	}
	return nil
}
