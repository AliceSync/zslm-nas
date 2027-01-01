package appliance

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPackageBudgetUsesExactPlan(t *testing.T) {
	const in = "Package: alpha\nVersion: 1.0-1\nInstalled-Size: 900\nArchitecture: amd64\n\nPackage: alpha\nVersion: 1.0-2\nInstalled-Size: 100\nArchitecture: amd64\n\nPackage: data\nVersion: 2:1.1-1\nArchitecture: all\nInstalled-Size: 512\n"
	changes := []Package{{Name: "alpha:amd64", To: "1.0-2"}, {Name: "data", To: "2:1.1-1"}}
	if n, e := packageSizes(in, changes); e != nil || n != 614<<10 {
		t.Fatal(n, e)
	}
	for _, bad := range []Package{{Name: "alpha:arm64", To: "1.0-2"}, {Name: "alpha", To: "1.0-3"}, {Name: "unknown", To: "1"}} {
		if _, e := packageSizes(in, []Package{bad}); e == nil {
			t.Fatal(bad)
		}
	}
	for _, optional := range []bool{true, false} {
		floor := int64(1 << 30)
		if optional {
			floor = 4 << 30
		}
		room := SystemSpace{Free: floor + 2048}
		if e := requireCapacity(room, 1024, 1024, optional); e != nil {
			t.Fatal(e)
		}
		for _, v := range [][2]int64{{1025, 1024}, {-1, 0}, {0, -1}, {math.MaxInt64, 1}} {
			if requireCapacity(room, v[0], v[1], optional) == nil {
				t.Fatal(v)
			}
		}
	}
	if requireCapacity(SystemSpace{Free: 2 << 30}, 100, 200, false) != nil || requireCapacity(SystemSpace{Free: 2 << 30}, 100, 200, true) == nil {
		t.Fatal("regular installs competed with updates")
	}
}

func TestSystemAllocationCoversMaintenanceAndReleases(t *testing.T) {
	m := harness(t)
	lock, err := LockAllocation(m.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := LockAllocation(m.Dir); !errors.Is(err, ErrAllocating) {
		t.Fatal("reused budget", err)
	}
	if _, err = SystemVolume(m.Dir); err != nil {
		t.Fatal("read-only inspection blocked", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(m.Dir, link); err != nil {
		t.Fatal(err)
	}
	if other, err := LockAllocation(link); err == nil || errors.Is(err, ErrAllocating) {
		if other != nil {
			other.Close()
		}
		t.Fatal("followed a directory link", err)
	}
	m.plan = "Inst systemd [257.1] (257.2 Debian:13.1/stable [amd64])\n"
	if err = m.runUpdate(t.Context(), &Report{Kind: "check"}, Default()); err != nil {
		t.Fatal("checks blocked", err)
	}
	if err = m.runUpdate(t.Context(), &Report{Kind: "upgrade"}, Default()); !errors.Is(err, ErrAllocating) {
		t.Fatal("upgrade used the same free space", err)
	}
	for _, call := range m.calls {
		if slices.Contains(call, "--download-only") || slices.Contains(call, "-y") {
			t.Fatal("started allocating before acquiring the lock")
		}
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err = m.runUpdate(t.Context(), &Report{Kind: "upgrade"}, Default()); err != nil || m.plan != "" {
		t.Fatal("could not retry upgrade", err)
	}
	next, err := LockAllocation(m.Dir)
	if err != nil {
		t.Fatal("maintenance leaked the allocation", err)
	}
	next.Close()
}
