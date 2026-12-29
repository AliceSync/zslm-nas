package appsvc

import (
	"bytes"
	"testing"

	"github.com/AliceSync/zslm-nas/gnapp"
)

func TestWatchKeepsOnlyAggregates(t *testing.T) {
	r := gnapp.Request{App: "gn-watch", Action: "tick", Files: []gnapp.Entry{{Name: "private.txt", Size: 13}}, More: true}
	if p := Handle(r); p.Error == "" || p.Save {
		t.Fatal("partial result saved")
	}
	r.More = false
	for i := 0; i < 61; i++ {
		p := Handle(r)
		if p.Validate() != nil || !p.Save || bytes.Contains(p.Data, []byte("private.txt")) {
			t.Fatal("invalid history")
		}
		r.Data = p.Data
	}
	r.Action = "open"
	if p := Handle(r); len(p.Rows) != 60 || p.Save {
		t.Fatal("history limit")
	}
}
