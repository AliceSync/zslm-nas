package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Run only against a freshly installed lab target with no volumes and a known
// NVMe layout (24/16 GiB, 48/20 GiB or 48/32 GiB). The parent is never submitted for an action.
func (g *guest) reserved(pass string, systemGiB int64) error {
	diskGiB := int64(48)
	if systemGiB == 16 {
		diskGiB = 24
	} else if systemGiB != 20 && systemGiB != 32 {
		return errors.New("unknown lab layout")
	}
	upper := (diskGiB - systemGiB) << 30
	const part = "nvme0n1p4"
	const name = "spare"
	type disk struct {
		Name, DataPartition, Serial, Blocked string
		Size                                 int64
		Mounts                               []string
	}
	read := func() (disk, error) {
		var result struct {
			Disks   []disk
			Volumes []struct{ Name string }
		}
		if e := g.call("host?op=inventory", nil, &result); e != nil {
			return disk{}, e
		}
		var device disk
		parent := false
		for _, d := range result.Disks {
			if d.Name == "nvme0n1" && d.Size == diskGiB<<30 && d.Serial == "ZSLMNAS-QEMU-01" && slices.Contains(d.Mounts, "/") && d.Blocked != "" {
				parent = true
			}
			if d.Name == part && len(d.DataPartition) == 36 && d.Serial == "PARTUUID="+d.DataPartition && d.Size >= upper-(1<<30) && d.Size < upper && d.Blocked == "" && len(d.Mounts) == 0 {
				device = d
			}
		}
		if len(result.Volumes) != 0 || !parent || device.Name == "" {
			return device, errors.New("requires an empty lab guest on the selected layout with a separate data partition")
		}
		return device, nil
	}
	checkHome := func(present bool) error {
		var result struct{ Homes []struct{ Path string } }
		if e := g.call("homes", nil, &result); e != nil {
			return e
		}
		if !present && len(result.Homes) == 0 || present && len(result.Homes) == 1 && result.Homes[0].Path == "/spare/user/labadmin" {
			return nil
		}
		return errors.New("wrong personal directory after change in storage")
	}
	d, e := read()
	if e != nil {
		return e
	}
	if e = checkHome(false); e != nil {
		return e
	}
	var done any
	call := func(r map[string]any, reply any, auth bool) error {
		body := map[string]any{"request": r}
		if auth {
			body["password"] = pass
		}
		return g.call("host", body, reply)
	}
	if call(map[string]any{"op": "plan", "name": name, "level": "zfs", "disks": []string{part}}, &done, false) == nil {
		return errors.New("allowed ZFS on a boot partition")
	}
	for _, verb := range []string{"delete", "destroy", "reclaim", "keep"} {
		if e = g.create(name, part, pass); e != nil {
			return e
		}
		if e = checkHome(true); e != nil {
			return e
		}
		if verb == "keep" {
			break
		}
		if verb == "destroy" || verb == "reclaim" {
			if e = g.call("files?view=personal", map[string]string{"action": "mkdir", "path": "/spare/user/labadmin/test"}, &done); e != nil {
				return e
			}
			if call(map[string]any{"op": "delete-plan", "name": name}, &done, false) == nil {
				return errors.New("nonempty pool considered empty")
			}
		}
		if e = call(map[string]any{"op": "unmount", "name": name}, &done, false); e != nil {
			return e
		}
		if e = checkHome(false); e != nil {
			return e
		}
		r := map[string]any{"op": verb + "-plan", "name": name}
		if verb == "reclaim" {
			r["disks"] = []string{part}
		} else {
			if e = call(map[string]any{"op": "mount", "name": name}, &done, false); e != nil {
				return e
			}
			if e = checkHome(true); e != nil {
				return e
			}
		}
		var preview struct {
			Plan struct {
				Disks                []disk
				Phrase, Token, Level string
			}
		}
		if e = call(r, &preview, false); e != nil {
			return e
		}
		p := preview.Plan
		if len(p.Disks) != 1 || p.Disks[0].Name != part || p.Disks[0].DataPartition != d.DataPartition || !strings.HasPrefix(p.Phrase, strings.ToUpper(verb)+" spare ") || p.Level != "single" || p.Token == "" {
			return errors.New("unexpected removal target")
		}
		r["op"], r["token"], r["confirm"] = verb, p.Token, p.Phrase
		if e = call(r, &done, true); e != nil {
			return e
		}
		cur, e := read()
		if e != nil {
			return e
		}
		if d.DataPartition != cur.DataPartition || d.Size != cur.Size {
			return errors.New("boot disk layout changed")
		}
		fmt.Println("verified", verb, "on reserved GPT partition")
	}
	fmt.Println("verified create, offline, remount, empty deletion, destroy, reclaim and reuse")
	return nil
}
