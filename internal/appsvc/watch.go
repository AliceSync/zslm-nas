package appsvc

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
)

// watch retains only aggregate counters in the scheduler account's private
// state. File names and directory listings are not kept between scans.
type sample struct {
	When    time.Time `json:"when"`
	Bytes   int64     `json:"bytes"`
	Files   int       `json:"files"`
	Folders int       `json:"folders"`
}

func watch(r gnapp.Request) gnapp.Page {
	var history []sample
	if len(r.Data) > 0 && json.Unmarshal(r.Data, &history) != nil {
		return problem("历史数据损坏，请从备份恢复")
	}
	p := gnapp.Page{Title: "潮汐巡检", Summary: "请在商店中指定运行成员与扫描目录。使用该成员登录即可查看最近 60 次巡检。只统计当前层，目录最多可有 256 个可见项目。"}
	switch r.Action {
	case "tick":
		if r.More {
			return problem("超过 256 个可见项目，未记录部分结果。请改用较小目录。")
		}
		next := sample{When: time.Now().UTC()}
		for _, f := range r.Files {
			if f.Dir {
				next.Folders++
			} else {
				next.Files++
				if next.Bytes+f.Size < next.Bytes {
					return problem("总大小超出可统计范围")
				}
				next.Bytes += f.Size
			}
		}
		history = append([]sample{next}, history...)
		history = history[:min(len(history), 60)]
		p.Save = true
		p.Data, _ = json.Marshal(history)
	case "open":
	default:
		return problem("此应用仅支持定时巡检")
	}
	if len(history) > 0 {
		p.Summary = fmt.Sprintf("最近 %d 次巡检 · 仅统计授权目录当前层的可见项目，不含子目录内容。时间为 UTC。", len(history))
		for i, x := range history {
			row := gnapp.Row{Title: x.When.UTC().Format("2006-01-02 15:04 UTC"), Body: fmt.Sprintf("%d 个文件 · %d 个子目录 · %d 字节", x.Files, x.Folders, x.Bytes)}
			if i+1 < len(history) {
				prev := history[i+1]
				row.Body += fmt.Sprintf("\n与上次相比，文件数 %+d，大小 %+d 字节", x.Files-prev.Files, x.Bytes-prev.Bytes)
			}
			p.Rows = append(p.Rows, row)
		}
	}
	return p
}
