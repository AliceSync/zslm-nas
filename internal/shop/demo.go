package shop

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Demo is an in-memory fixture. There is deliberately no installation of
// uploaded binaries, filesystem access, outbound traffic or external process.
type demo struct {
	mu     sync.Mutex
	state  Status
	config map[string][]byte
}

func NewDemo() Transport {
	key := Key{Role: "publisher", Name: "演示发行者", Public: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
	p := Package{Build: Build{Manifest: app.Manifest{ID: "pocket-notes", Name: "口袋便笺", Summary: "演示个人便笺及可选的目录导出。", Minimum: "0.9.0", Version: "0.9.0", Schema: 1, Entry: app.Entry, Platform: app.Platform, Publisher: key.Name, Key: key.Public, Resources: app.Resources{ConfigKiB: 32, MemoryMiB: 96, CPUPercent: 40, Tasks: 24}, Permissions: []app.Permission{{Name: "list", Reason: "列出目标文件夹。"}, {Name: "create", Reason: "导出便笺，不覆盖原件。"}}}, Digest: secure.Digest("demo note"), Installed: time.Now().UTC()}, Active: true}
	return &demo{state: Status{Demo: true, Keys: []Key{key}, Token: secure.Random(16), Packages: []Package{p}}, config: map[string][]byte{}}
}
func (d *demo) Shop(_ context.Context, c Command, in io.Reader) (Result, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if in != nil {
		return Result{}, errors.New("演示环境不会安装外来程序")
	}
	if c.Op != "status" {
		if c.Token != d.state.Token || len(d.state.Packages) != 1 {
			return Result{}, ErrChanged
		}
		p := &d.state.Packages[0]
		if p.Manifest.ID != c.ID || p.Digest != c.Digest {
			return Result{}, ErrChanged
		}
		cfg := d.config[c.Instance]
		switch c.Op {
		case "run":
			if c.Request == nil || !p.Active {
				return Result{}, ErrOffline
			}
			r := c.Request
			pg := app.Page{Title: "口袋便笺", Text: string(cfg), Placeholder: "输入新便笺", Buttons: []app.Button{{Action: "save", Label: "保存便笺"}, {Action: "export", Label: "导出到当前目录"}}}
			if r.Action == "save" {
				pg.Config = []byte(r.Input)
				pg.Save = true
				pg.Text = r.Input
			}
			if r.Action == "export" {
				pg.Write = &app.Write{Operation: "create", Name: "便笺.txt", Content: slices.Clone(cfg)}
			}
			return Result{Page: &pg, Used: len(cfg), Revision: gnapp.Hash(cfg)}, nil
		case "backup":
			return Result{Config: slices.Clone(cfg), Revision: gnapp.Hash(cfg)}, nil
		case "restore", "save":
			if len(c.Config) > 32768 || gnapp.Hash(cfg) != c.Revision || c.Op == "restore" && p.Active {
				return Result{}, ErrChanged
			}
			d.config[c.Instance] = slices.Clone(c.Config)
			return Result{}, nil
		case "start":
			p.Active = true
		case "stop":
			p.Active = false
		case "auto":
			p.Auto = c.Auto
		default:
			return Result{}, os.ErrPermission
		}
		d.state.Token = secure.Random(16)
	}
	st := d.state
	st.Packages = slices.Clone(st.Packages)
	return Result{Status: &st}, nil
}
