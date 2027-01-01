package host

import (
	"errors"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/appliance"
)

func TestSwapMemoryBudgetAndScope(t *testing.T) {
	space := appliance.SystemSpace{Available: 64 << 30}
	for _, n := range []int{-256, 0, 128, 257, 65537, 65792} {
		if swapSize(n, space) == nil {
			t.Fatal(n)
		}
	}
	for _, n := range []int{256, 512, 65536} {
		if e := swapSize(n, space); e != nil {
			t.Fatal(e)
		}
	}
	space.Available = (256 << 20) - 1
	if swapSize(256, space) == nil {
		t.Fatal("maintenance reserve consumed")
	}
	const header = "Filename Type Size Used Priority\n"
	const mem = "MemTotal: 2000 kB\nMemAvailable: 1000 kB\n"
	const path = "/var/lib/zslm-nas-agent/paging.swap"
	const active = path + " file 262140 128 -3\n"
	s, e := readSwap(header+"/dev/zram0 partition 1024 64 -2\n"+active, mem, path)
	if e != nil || !s.Active || s.Used != 128<<10 || s.Other != 1<<20 || s.Available != 1000<<10 || s.Total != 2000<<10 {
		t.Fatal(s, e)
	}
	for _, v := range []string{"", header + active + active, header + path + " file 1 2 3", header + path + " partition 1 1 3", header + "/dev/vda -"} {
		if _, e := readSwap(v, mem, path); e == nil {
			t.Error("inconsistent swaps accepted")
		}
	}
}

func TestSystemAllocationBlocksSwapCreationOnly(t *testing.T) {
	m := &Machine{db: t.TempDir()}
	lock, err := appliance.LockAllocation(m.db)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	reply, err := m.swap(t.Context(), Request{})
	if err != nil || reply.Space == nil || reply.Swap == nil {
		t.Fatal("status blocked", err)
	}
	if _, err = m.swap(t.Context(), Request{Owner: "alice", Token: reply.Swap.Token, Action: "create", SizeMiB: 256}); !errors.Is(err, appliance.ErrAllocating) {
		t.Fatal("swap raced system allocation", err)
	}
}
