package appsvc

import (
	"cmp"
	"fmt"
	"math"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
)

const (
	picture = "照片"
	audio   = "音乐"
	video   = "视频"
)

func category(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".png", ".gif", ".jpg", ".jpeg", ".webp", ".avif":
		return picture
	case ".mp4", ".webm", ".mov", ".m4v", ".mkv":
		return video
	case ".flac", ".mp3", ".ogg", ".wav", ".aac", ".m4a", ".opus":
		return audio
	case ".txt", ".md", ".pdf", ".csv", ".doc", ".docx", ".odt", ".xlsx", ".pptx", ".epub", ".rtf":
		return "文档"
	case ".7z", ".zip", ".rar", ".tar", ".xz", ".gz", ".zst", ".bz2":
		return "压缩包"
	case ".qcow2", ".iso", ".img", ".vmdk", ".raw":
		return "磁盘镜像"
	default:
		return "其他"
	}
}

func formatSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	amount := float64(n) / 1024
	for i, unit := range units {
		if amount < 1024 || i == len(units)-1 {
			return fmt.Sprintf("%.2f %s", amount, unit)
		}
		amount /= 1024
	}
	return ""
}
func gallery(r gnapp.Request) gnapp.Page {
	kinds := map[string]string{"open": "", "photo": picture, "video": video, "audio": audio}
	want, ok := kinds[r.Action]
	if !ok {
		return problem("请在放映室中选择媒体类型")
	}
	p := gnapp.Page{Title: "光影放映室", Actions: []gnapp.Button{
		{Action: "open", Label: "全部"}, {Action: "photo", Label: picture}, {Action: "audio", Label: audio}, {Action: "video", Label: video},
	}}
	list := slices.Clone(r.Files)
	slices.SortFunc(list, func(a, b gnapp.Entry) int {
		if n := cmp.Compare(b.Modified, a.Modified); n != 0 {
			return n
		}
		return cmp.Compare(a.Name, b.Name)
	})
	for _, v := range list {
		k := category(v.Name)
		if v.Dir || k != picture && k != audio && k != video || want != "" && k != want {
			continue
		}
		desc := k + " · " + formatSize(v.Size)
		if v.Modified != 0 {
			desc += " · " + time.Unix(v.Modified, 0).UTC().Format("2006-01-02 UTC")
		}
		p.Rows = append(p.Rows, gnapp.Row{Title: v.Name, Body: desc, Media: v.Name})
	}
	p.Summary = fmt.Sprintf("当前层共 %d 个匹配项，按修改时间排列。仅可播放拥有读取权限的文件。", len(p.Rows))
	if r.More {
		p.Summary = "仅显示前 256 个可见条目中的匹配项。" + p.Summary
	}
	if len(r.Files) == 0 {
		p.Summary = "未找到条目。请检查目录授权或切换到含媒体文件的文件夹。"
	}
	return p
}

func usage(r gnapp.Request) gnapp.Page {
	if r.Action != "open" && r.Action != "largest" && r.Action != "export" {
		return problem("不支持此统计方式")
	}
	type group struct {
		name  string
		count int
		bytes int64
	}
	var total int64
	var list []gnapp.Entry
	groups := map[string]*group{}
	for _, v := range r.Files {
		if v.Dir {
			continue
		}
		if v.Size < 0 || v.Size > math.MaxInt64-total {
			return problem("文件总大小超出可统计范围")
		}
		list = append(list, v)
		typ := category(v.Name)
		if groups[typ] == nil {
			groups[typ] = &group{name: typ}
		}
		groups[typ].count++
		groups[typ].bytes += v.Size
		total += v.Size
	}
	p := gnapp.Page{Title: "空间分析", Actions: []gnapp.Button{{Action: "open", Label: "类型分布"}, {Action: "largest", Label: "大文件排行"}}}
	if len(list) == 0 {
		if r.Action == "export" {
			return problem("尚无可导出的文件统计")
		}
		p.Summary = "请指定包含文件的目录。只统计当前层，不计算子目录。"
		return p
	}
	p.Summary = fmt.Sprintf("当前层 %d 个文件，逻辑大小 %s。按文件长度统计，不含子目录。", len(list), formatSize(total))
	if r.More {
		p.Summary = "仅统计列表前 256 项中的文件。" + p.Summary
	}
	percentage := func(n int64) *int {
		pct := 0
		if total > 0 {
			pct = int(math.Round(float64(n) * 100 / float64(total)))
		}
		return &pct
	}
	if r.Action == "largest" {
		slices.SortFunc(list, func(a, b gnapp.Entry) int {
			if n := cmp.Compare(b.Size, a.Size); n != 0 {
				return n
			}
			return cmp.Compare(a.Name, b.Name)
		})
		for _, v := range list[:min(20, len(list))] {
			pct := percentage(v.Size)
			p.Rows = append(p.Rows, gnapp.Row{Title: v.Name, Body: fmt.Sprintf("%s · %d%%", formatSize(v.Size), *pct), Percent: pct})
		}
		return p
	}
	var ordered []*group
	for _, g := range groups {
		ordered = append(ordered, g)
	}
	slices.SortFunc(ordered, func(a, b *group) int {
		if n := cmp.Compare(b.bytes, a.bytes); n != 0 {
			return n
		}
		return cmp.Compare(a.name, b.name)
	})
	var report strings.Builder
	report.WriteString(p.Summary + "\n")
	for _, g := range ordered {
		pct := percentage(g.bytes)
		row := gnapp.Row{Title: g.name, Body: fmt.Sprintf("%d 个文件 · %s · %d%%", g.count, formatSize(g.bytes), *pct), Percent: pct}
		p.Rows = append(p.Rows, row)
		fmt.Fprintf(&report, "%s\t%s\t%d 字节\n", g.name, row.Body, g.bytes)
	}
	p.Actions = append(p.Actions, gnapp.Button{Action: "export", Label: "导出统计"})
	if r.Action == "export" {
		p.Export = []byte(report.String())
	}
	return p
}
