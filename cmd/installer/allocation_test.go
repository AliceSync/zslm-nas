//go:build linux && amd64

package main

import (
	"strings"
	"testing"
)

func TestInstallerStorageAllocation(t *testing.T) {
	d := disk{block: candidate()}
	a := app{picked: d}
	a.show(confirm, "typed")
	if a.allocation != "" {
		t.Fatal("small disk should default to whole")
	}
	whole, e := d.allocation("")
	table, err := whole.table()
	if e != nil || err != nil || table != layout || whole.acceptSize(whole.part(4), "8:4", 2<<30, 0) {
		t.Fatal(table, e, err)
	}
	if _, e = d.allocation("16"); e == nil {
		t.Fatal("no room for data")
	}
	d.Size = 48 << 30
	d.Name = "nvme0n1"
	a.picked = d
	a.show(confirm, "typed")
	if a.allocation != "32" {
		t.Fatal(a.allocation)
	}
	for _, v := range []string{"-1", "00", "15", "16.0", " 32", "32 ", "1e0", "47", "48", "1000000000000000"} {
		if _, e = d.allocation(v); e == nil {
			t.Error("accepted", v)
		}
	}
	for _, n := range []string{"16", "32", "46"} {
		selectDisk, e := d.allocation(n)
		if e != nil || verifySelection(selectDisk, d.Name, []disk{d}) != nil {
			t.Fatal(e)
		}
		table, e := selectDisk.table()
		if e != nil || !strings.Contains(table, "size="+n+"GiB, type=0FC6") || !strings.HasSuffix(table, "name=ZSLMNAS_DATA\n") || strings.Count(table, "type=") != 4 {
			t.Fatal(table, e)
		}
		sz := selectDisk.systemGiB
		root := sz << 30
		data := d.Size - root - (304 << 20)
		if !d.acceptSize(d.part(3), "8:3", root, sz) || !d.acceptSize(d.part(4), "8:4", data, sz) {
			t.Fatal(table)
		}
		if d.acceptSize(d.part(3), "8:3", root-1, sz) || d.acceptSize(d.part(4), "8:4", data+(3<<20), sz) || d.acceptSize(d.part(4), "8:4", data-(1<<20), sz) || d.acceptSize(d.part(4), "8:4", data, ^uint64(0)) {
			t.Fatal("wrong geometry allowed")
		}
	}
}

func TestSplitRangeIncludesBootSpace(t *testing.T) {
	minimum := uint64((16 << 30) + bootReserve + minData)
	for size, want := range map[uint64]uint64{0: 0, 16 << 30: 0, minimum - 1: 0, minimum: 16, 24 << 30: 22, 33 << 30: 31, 48 << 30: 46} {
		b := block{Size: size}
		if got := b.maxSystemGiB(); got != want || b.canSplit(want) != (want > 0) || b.canSplit(want+1) || b.canSplit(^uint64(0)) {
			t.Fatalf("size %d, split maximum %d, want %d", size, got, want)
		}
	}
}
