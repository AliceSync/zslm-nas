// The example publisher is intentionally unsigned in the source tree.
// Generate a dedicated development key outside the checkout to try it.
package main

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/AliceSync/go-nas/gnapp"
)

func main() {
	if gnapp.Serve(handle) != nil {
		os.Exit(1)
	}
}
func handle(r gnapp.Request) gnapp.Page {
	p := gnapp.Page{Title: "字数统计", Summary: "请选择 256 KiB 以内的 UTF-8 文本。", Actions: []gnapp.Button{{Action: "count", Label: "开始统计"}, {Action: "export", Label: "导出报告"}}}
	if r.Action == "open" {
		return p
	}
	if r.Selected == "" || !utf8.Valid(r.Content) {
		return gnapp.Page{Error: "请选择 UTF-8 文本文件"}
	}
	s := string(r.Content)
	lines := strings.Count(s, "\n")
	if len(s) > 0 && !strings.HasSuffix(s, "\n") {
		lines++
	}
	p.Summary = fmt.Sprintf("%s\n字符 %d · 行数 %d · 空白分词 %d", r.Selected, utf8.RuneCount(r.Content), lines, len(strings.Fields(s)))
	if r.Action == "export" {
		p.Export = []byte(p.Summary + "\n")
	}
	return p
}
