package main

import (
	"strings"
	"testing"

	"github.com/AliceSync/go-nas/gnapp"
)

func TestCountAndExport(t *testing.T) {
	for _, v := range []struct{ input, summary string }{
		{"", "字符 0 · 行数 0 · 空白分词 0"},
		{"晴海\nGo NAS\n", "字符 10 · 行数 2 · 空白分词 3"},
		{"hello\nworld", "字符 11 · 行数 2 · 空白分词 2"},
	} {
		r := gnapp.Request{Action: "count", Selected: "sample.txt", Content: []byte(v.input)}
		p := handle(r)
		if !strings.Contains(p.Summary, v.summary) || len(p.Export) != 0 || p.Validate() != nil {
			t.Fatalf("%+v", p)
		}
		r.Action = "export"
		if q := handle(r); string(q.Export) != p.Summary+"\n" || q.Validate() != nil {
			t.Fatal("export failed")
		}
	}
	if handle(gnapp.Request{Action: "count", Selected: "bad.txt", Content: []byte{0xff}}).Error == "" {
		t.Fatal("accepted invalid UTF-8")
	}
}
