package main

import (
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/gnapp"
)

func TestCountAndExport(t *testing.T) {
	for _, v := range []struct{ input, summary string }{
		{"", "字符 0 · 行数 0 · 空白分词 0"},
		{"你好\nZSLM X\n", "字符 10 · 行数 2 · 空白分词 3"},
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

func TestOptionalExportNotice(t *testing.T) {
	r := gnapp.Request{Action: "notice"}
	cfg := handle(r)
	if !cfg.SaveConfig || len(cfg.Config) == 0 || cfg.Notify || cfg.Save || cfg.Validate() != nil {
		t.Fatal(cfg)
	}
	r.Config = cfg.Config
	r.Action = "count"
	r.Selected = "example.txt"
	r.Content = []byte("word")
	if p := handle(r); p.Notify || p.SaveConfig || len(p.Export) != 0 {
		t.Fatal(p)
	}
	r.Action = "export"
	if p := handle(r); !p.Notify || len(p.Export) == 0 || p.Validate() != nil {
		t.Fatal(p)
	}
	r.Action = "notice"
	if p := handle(r); !p.SaveConfig || len(p.Config) != 0 || p.Notify {
		t.Fatal(p)
	}
}
