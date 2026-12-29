package appsvc

import (
	"math"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/gnapp"
)

func TestMetadataOnlyMediaAndUsage(t *testing.T) {
	r := gnapp.Request{App: "gn-media", Action: "open", More: true, Files: []gnapp.Entry{
		{Name: "folder.mov", Dir: true, Size: 10},
		{Name: "x.JPG", Size: 150, Modified: 123},
		{Name: "y.webm", Size: 450, Modified: 789},
		{Name: "z.json", Size: 0},
	}}
	p := Handle(r)
	if p.Validate() != nil || len(p.Rows) != 2 || p.Rows[0].Media != "y.webm" || !strings.Contains(p.Summary, "256") || p.Save {
		t.Fatalf("unexpected gallery: %+v", p)
	}
	r.Action = "photo"
	if p = Handle(r); len(p.Rows) != 1 || p.Rows[0].Media != "x.JPG" {
		t.Fatal("extension or directory handling")
	}
	r.Action = "export"
	if Handle(r).Error == "" {
		t.Fatal("media export")
	}
	r.App = "gn-space"
	p = Handle(r)
	if p.Validate() != nil || len(p.Rows) != 3 || *p.Rows[0].Percent != 75 || !strings.Contains(string(p.Export), "450 字节") || strings.Contains(string(p.Export), "y.webm") {
		t.Fatalf("bad summary %+v", p)
	}
	r.Action = "largest"
	if p = Handle(r); p.Rows[0].Title != "y.webm" || p.Rows[2].Title != "z.json" || len(p.Export) != 0 {
		t.Fatal("largest")
	}
	r.Files[1].Size = math.MaxInt64
	if Handle(r).Error == "" {
		t.Fatal("size overflow")
	}
	r.Files = r.Files[3:]
	if p = Handle(r); p.Validate() != nil || *p.Rows[0].Percent != 0 {
		t.Fatal("zero total")
	}
}

func TestPageGuards(t *testing.T) {
	for _, s := range []string{"/local/b.mp4", "..", "../name", "dir/name", "file\x00.png", "a\\b"} {
		if (gnapp.Page{Rows: []gnapp.Row{{Media: s}}}).Validate() == nil {
			t.Fatal("unsafe media name", s)
		}
	}
	for _, n := range []int{-1, 101} {
		if (gnapp.Page{Rows: []gnapp.Row{{Percent: &n}}}).Validate() == nil {
			t.Fatal("percentage", n)
		}
	}
}
