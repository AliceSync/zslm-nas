// Package appsvc implements the catalogue included in the 作死Nas binary.
// In production these handlers run in exactly the same sandbox as other apps.
package appsvc

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
)

func Catalog() []gnapp.Manifest {
	return []gnapp.Manifest{
		{ID: "gn-media", Name: "光影放映室", Version: "1.0.0", Summary: "按类型和时间浏览照片、音乐与视频。原文件只交给桌面播放器。", Publisher: "作死Nas", Permissions: []string{"list"}},
		{ID: "gn-space", Name: "空间分析", Version: "1.0.0", Summary: "查看当前目录各类文件的大小占比和大文件排行，可导出统计。", Publisher: "作死Nas", Permissions: []string{"list", "create"}},
		{ID: "gn-notes", Name: "晴空便笺", Version: "1.0.0", Summary: "为每个账户保存独立的纯文本便笺，可导出到授权文件夹。", Publisher: "作死Nas", Permissions: []string{"create"}},
		{ID: "gn-tasks", Name: "星轨清单", Version: "1.0.0", Summary: "记录待办、标记完成和清理项目。无需读取磁盘。", Publisher: "作死Nas", Permissions: []string{}},
		{ID: "gn-shelf", Name: "书架清册", Version: "1.0.0", Summary: "整理指定目录当前可见的文件，生成一份纯文本清单。只读取名称与大小。", Publisher: "作死Nas", Permissions: []string{"list", "create"}},
		{ID: "gn-watch", Name: "潮汐巡检", Version: "1.0.0", Summary: "定时记录授权目录的文件数量与大小变化。不读取内容，不修改原文件。", Publisher: "作死Nas", Permissions: []string{"list", "background"}},
	}
}
func Run() error {
	if os.Geteuid() == 0 {
		return os.ErrPermission
	}
	return gnapp.Serve(Handle)
}

type note struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	Done bool   `json:"done"`
}

func problem(s string) gnapp.Page { return gnapp.Page{Error: s} }

func Handle(r gnapp.Request) gnapp.Page {
	switch r.App {
	case "gn-media":
		return gallery(r)
	case "gn-space":
		return usage(r)
	}
	if r.App == "gn-watch" {
		return watch(r)
	}
	if r.App == "gn-shelf" {
		return shelf(r)
	}
	tasks := r.App == "gn-tasks"
	if r.App != "gn-notes" && !tasks {
		return problem("未安装此应用")
	}
	var data []note
	if len(r.Data) > 0 && json.Unmarshal(r.Data, &data) != nil {
		return problem("应用数据损坏，请联系管理员恢复备份")
	}
	item := slices.IndexFunc(data, func(n note) bool { return n.ID == r.Item })
	p := gnapp.Page{Title: "晴空便笺", Hint: "写一张便笺…", Actions: []gnapp.Button{{Action: "add", Label: "保存便笺"}}}
	if tasks {
		p.Title = "星轨清单"
		p.Hint = "下一件想完成的事…"
		p.Actions[0].Label = "添加待办"
	}
	switch r.Action {
	case "open":
	case "add":
		body := strings.TrimSpace(r.Input)
		if body == "" || len(data) >= 100 {
			return problem("内容不能为空，最多保存 100 条")
		}
		data = append([]note{{ID: strconv.FormatInt(time.Now().UnixNano(), 36), Text: body}}, data...)
		p.Save = true
	case "remove", "toggle", "export":
		if item < 0 {
			return problem("条目已变更，请刷新")
		}
		switch r.Action {
		case "remove":
			data = slices.Delete(data, item, item+1)
			p.Save = true
		case "toggle":
			if !tasks {
				return problem("操作无效")
			}
			data[item].Done = !data[item].Done
			p.Notify = data[item].Done
			p.Save = true
		case "export":
			if tasks {
				return problem("操作无效")
			}
			p.Export = []byte(data[item].Text + "\n")
		}
	default:
		return problem("操作无效")
	}
	if p.Save {
		p.Data, _ = json.Marshal(data)
		if len(p.Data) > gnapp.MaxState {
			return problem("应用空间已满，请移除部分旧条目")
		}
	}
	completed := 0
	for i, n := range data {
		title := fmt.Sprintf("便笺 %02d", len(data)-i)
		btn := gnapp.Button{Action: "export", Label: "导出"}
		if tasks {
			title = "待完成"
			btn = gnapp.Button{Action: "toggle", Label: "完成"}
			if n.Done {
				title = "已完成"
				completed++
				btn.Label = "恢复"
			}
		}
		p.Rows = append(p.Rows, gnapp.Row{ID: n.ID, Title: title, Body: n.Text, Actions: []gnapp.Button{btn, {Action: "remove", Label: "删除"}}})
	}
	p.Summary = fmt.Sprintf("个人空间 · %d 条便笺", len(data))
	if tasks {
		p.Summary = fmt.Sprintf("已完成 %d / %d", completed, len(data))
	}
	return p
}

func shelf(r gnapp.Request) gnapp.Page {
	p := gnapp.Page{Title: "书架清册", Actions: []gnapp.Button{{Action: "export", Label: "导出清册"}}}
	var text strings.Builder
	var sum int64
	for _, f := range r.Files {
		size := fmt.Sprintf("%d 字节", f.Size)
		if f.Dir {
			size = "文件夹"
		} else {
			sum += f.Size
		}
		fmt.Fprintf(&text, "%s\t%s\n", size, f.Name)
		p.Rows = append(p.Rows, gnapp.Row{Title: f.Name, Body: size})
	}
	p.Summary = fmt.Sprintf("当前目录前 256 项 · 已列出 %d 项 · 文件共 %d 字节", len(p.Rows), sum)
	if r.Action == "export" {
		p.Export = []byte(p.Summary + "\n" + text.String())
	}
	return p
}
