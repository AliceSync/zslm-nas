//go:build nasprototype

package web

import (
	"testing"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func TestPlayerLinksOnlyReferenceVisibleEntries(t *testing.T) {
	d := &model.State{Users: map[string]model.Account{"mei": {Role: "member"}}, Rules: []model.Rule{{Subject: "user:mei", Path: "/", Allow: model.Browse | model.Read}}}
	p := &gnapp.Page{Rows: []gnapp.Row{{Media: "one.png"}, {Media: "one.png"}, {Media: "meta.mp4"}}}
	entries := []vault.Entry{{Path: "/local/one.png", Name: "one.png", Rights: model.Read | model.Browse, ETag: "checked"}, {Path: "/local/meta.mp4", Name: "meta.mp4", Rights: model.Browse}}
	if items, e := mediaEntries(p, entries, "mei", d); e != nil || len(items) != 1 || items[0].ETag != "checked" {
		t.Fatal(items, e)
	}
	d.Rules[0].Allow = model.Browse
	if items, e := mediaEntries(p, entries, "mei", d); e != nil || len(items) != 0 {
		t.Fatal("read revoke ignored")
	}
	p.Rows[1].Media = "hidden.mp4"
	if _, e := mediaEntries(p, entries, "mei", d); e == nil {
		t.Fatal("unlisted media reference")
	}
	p.Rows[1].Media = "one.png"
	entries[0].Dir = true
	if _, e := mediaEntries(p, entries, "mei", d); e == nil {
		t.Fatal("directory playback")
	}
}
