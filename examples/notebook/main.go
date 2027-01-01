// This application has no network or filesystem API. State and new files
// are explicit requests to the NAS broker. Build this example with CGO off.
package main

import (
	"fmt"
	"os"
	"strings"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
)

func notebook(r app.Request) app.Page {
	note := string(r.Config)
	page := app.Page{Title: "口袋便笺", Placeholder: "输入一段新便笺", Buttons: []app.Button{{Action: "save", Label: "保存便笺"}, {Action: "export", Label: "导出到当前目录"}}}
	switch r.Action {
	case "save":
		if strings.TrimSpace(r.Input) == "" {
			page.Text = "请输入便笺内容。"
			return page
		}
		note = r.Input
		page.Save = true
		page.Config = []byte(note)
	case "export":
		if note == "" {
			page.Text = "请先保存一条便笺。"
			return page
		}
		page.Write = &app.Write{Operation: "create", Name: "便笺.txt", Content: []byte(note)}
	}
	if note == "" {
		note = "还没有便笺。"
	}
	page.Text = note
	page.Rows = []app.Row{{Title: "当前目录", Text: fmt.Sprintf("本次列出 %d 项。", len(r.Files))}}
	return page
}
func main() {
	if app.Serve(notebook) != nil {
		os.Exit(1)
	}
}
