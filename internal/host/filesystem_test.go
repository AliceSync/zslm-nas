package host

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestVolumeFormats(t *testing.T) {
	for _, test := range []struct{ level, requested, expected string }{
		{"1", "", "ext4"}, {"single", "ext4", "ext4"}, {"single", "xfs", "xfs"}, {"5", "xfs", "xfs"},
		{"zfs", "", "zfs"}, {"zfs-raidz2", "zfs", "zfs"}, {"zfs-mirror", "xfs", ""}, {"zfs", "ext4", ""},
		{"single", "zfs", ""}, {"10", "btrfs", ""}, {"6", "-bad", ""},
	} {
		v := Volume{Name: "mymedia", Level: test.level, Filesystem: test.requested}
		if v.format() != test.expected || (validFormat(v.Level, v.Filesystem, v.Name) == nil) != (test.expected != "") {
			t.Fatal(test)
		}
		cmd, args, e := formatCommand(v)
		switch test.expected {
		case "xfs":
			if e != nil || cmd != mkfsXFS || !slices.Equal(args, []string{"-q", "-K", "-L", v.Name}) {
				t.Fatal(test, cmd, args, e)
			}
		case "ext4":
			if e != nil || cmd != mkfs || slices.Contains(args, "-F") != (v.Level == "single") {
				t.Fatal(test, cmd, args, e)
			}
		default:
			if e == nil {
				t.Fatal("block formatting not allowed", test)
			}
		}
	}
	if validFormat("single", "xfs", "abcdefghijklm") == nil {
		t.Fatal("overlong XFS label")
	}
	id := newID()
	r := &recorder{data: "UUID=" + id + "\nTYPE=xfs\n"}
	m := Machine{r: r}
	if got, e := m.filesystemID(t.Context(), "/dev/md2", "xfs"); e != nil || got != id {
		t.Fatal(got, e)
	}
	if _, e := m.filesystemID(t.Context(), "/dev/md2", "ext4"); e == nil {
		t.Fatal("wrong filesystem accepted")
	}
	r.data = strings.Replace(r.data, "xfs", "ext4", 1)
	if _, e := m.filesystemID(t.Context(), "/dev/md2", "xfs"); e == nil {
		t.Fatal("wrong filesystem accepted")
	}
}
func TestXFSPlan(t *testing.T) {
	d := NewDemo(t.TempDir())
	r := Request{Op: "plan", Owner: "owner", DisplayName: "家里的电影", Level: "1", Filesystem: "xfs", Disks: []string{"sdc", "sdd"}}
	x, e := d.Do(t.Context(), r)
	if e != nil || x.Plan.Filesystem != "xfs" || len(x.Plan.Name) > 12 {
		t.Fatal(x.Plan, e)
	}
	if _, e = d.Do(t.Context(), Request{Op: "commit", Owner: r.Owner, Token: x.Plan.Token, Confirm: x.Plan.Phrase, Filesystem: "ext4"}); e != nil {
		t.Fatal(e)
	}
	v := d.volumes[len(d.volumes)-1]
	if v.Name != x.Plan.Name || v.Filesystem != "xfs" || v.DisplayName != r.DisplayName {
		t.Fatal(v)
	}
}

func TestSingleMountAfterFormat(t *testing.T) {
	original := Disk{Name: "vda", Device: "254:0", Sequence: "23", Serial: "lab", Size: 4 << 30, Sector: 512}
	for _, fs := range []string{"ext4", "xfs"} {
		v := Volume{Name: "store", Stage: "formatted", Level: "single", FSID: newID(), Filesystem: fs, Disks: []Disk{original}}
		probed := "TYPE=" + fs + "\nUUID=" + v.FSID + "\n"
		expected := [][]string{{blkid, "-p", "-o", "export", "/dev/vda"}, {"/usr/bin/udevadm", "settle", "--timeout=3"}}
		for _, test := range []struct {
			label string
			alter func(*Disk)
			want  error
		}{
			{"ready", func(*Disk) {}, nil},
			{"generation", func(d *Disk) { d.Sequence = "24" }, errIdentity},
			{"device", func(d *Disk) { d.Device = "254:1" }, errIdentity},
			{"serial", func(d *Disk) { d.Serial = "changed" }, errIdentity},
			{"mounted", func(d *Disk) { d.Mounts = []string{"/elsewhere"} }, errIdentity},
			{"wrong fs", func(d *Disk) { d.FSType = "other" }, errFSID},
		} {
			t.Run(fs+"/"+test.label, func(t *testing.T) {
				r := &recorder{data: probed}
				m := &Machine{r: r}
				n := 0
				d, e := m.singleMountSource(t.Context(), v, func(context.Context) (Disk, error) {
					n++
					d := original
					if n > 1 {
						d.FSType = fs
						test.alter(&d)
					}
					return d, nil
				})
				if n != 2 || !errors.Is(e, test.want) || e == nil && d.FSType != fs || !reflect.DeepEqual(r.calls, expected) {
					t.Fatal(n, e, d, r.calls)
				}
			})
		}
		for _, test := range []struct {
			stage, kind string
			want        error
		}{
			{"formatted", fs, nil}, {"ready", fs, nil}, {"ready", "", errFSPending}, {"offline", "", errFSPending}, {"formatted", "other", errFSID},
		} {
			v.Stage = test.stage
			r := &recorder{data: probed}
			m := &Machine{r: r}
			n := 0
			_, e := m.singleMountSource(t.Context(), v, func(context.Context) (Disk, error) {
				n++
				d := original
				d.FSType = test.kind
				return d, nil
			})
			if n != 1 || !errors.Is(e, test.want) || len(r.calls) != 0 {
				t.Fatal(test, e, n, r.calls)
			}
		}
		v.Stage = "formatted"
		r := &recorder{data: strings.Replace(probed, v.FSID, newID(), 1)}
		m := &Machine{r: r}
		_, e := m.singleMountSource(t.Context(), v, func(context.Context) (Disk, error) { return original, nil })
		if !errors.Is(e, errFSID) || !reflect.DeepEqual(r.calls, expected[:1]) {
			t.Fatal(e, r.calls)
		}
	}
}

func TestPendingSingleMountIsBounded(t *testing.T) {
	d := Disk{Name: "vda", Device: "254:0", Sequence: "23", Serial: "lab", Size: 4 << 30, Sector: 512}
	v := Volume{Name: "pool", Level: "single", Stage: "formatted", FSID: newID(), Disks: []Disk{d}}
	for _, tc := range []struct {
		name   string
		cancel bool
		reads  int
		want   error
	}{
		{"timeout", false, 4, errFSPending}, {"cancel", true, 2, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &recorder{data: "TYPE=ext4\nUUID=" + v.FSID + "\n"}
			m := &Machine{r: r}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := 0
			_, e := m.singleMountSource(ctx, v, func(context.Context) (Disk, error) {
				n++
				if n == 2 && tc.cancel {
					cancel()
				}
				return d, nil
			})
			if !errors.Is(e, tc.want) || n != tc.reads || len(r.calls) != 2 || r.calls[0][0] != blkid || r.calls[1][0] != "/usr/bin/udevadm" {
				t.Fatal(n, e, r.calls)
			}
		})
	}
}
