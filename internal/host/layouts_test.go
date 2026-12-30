package host

import (
	"fmt"
	"testing"
)

func TestLayoutsMatchDiskPlan(t *testing.T) {
	f := Features{Single: true, RAID: true, ZFS: true}
	disks := make([]Disk, 16)
	for i := range disks {
		disks[i] = Disk{Name: "sd" + string(rune('a'+i)), Serial: fmt.Sprintf("disk-%d", i), Sector: 4096, Size: 1 << 40, Device: fmt.Sprintf("8:%d", 16*i), Sequence: fmt.Sprint(i + 1)}
	}
	for n, layouts := range availableLayouts(&f, 17) {
		req := Request{Name: "archive"}
		for i := 0; i < n; i++ {
			req.Disks = append(req.Disks, disks[i].Name)
		}
		for _, layout := range layouts {
			req.Level = layout.Level
			_, cap, e := selectDisks(req, disks)
			if e != nil || cap != int64(layout.Data)<<40 {
				t.Fatal(n, layout, e)
			}
		}
	}
	modes := availableLayouts(&f, 16)
	if len(modes[1]) != 2 || len(modes[2]) != 2 || len(modes[3]) != 2 || len(modes[4]) != 5 || len(modes[5]) != 4 || len(modes[16]) != 5 || dataDisks("5", 17) != 0 {
		t.Fatal(modes)
	}
	f.ZFSBlocked = true
	if l := availableLayouts(&f, 2); len(l[2]) != 1 || l[2][0].Level != "1" {
		t.Fatal(l)
	}
}
