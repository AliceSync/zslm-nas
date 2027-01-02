package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/notify"
	"github.com/AliceSync/zslm-nas/internal/shop"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

type appEvent struct {
	Action   string `json:"action"`
	Item     string `json:"item,omitempty"`
	Input    string `json:"input,omitempty"`
	Folder   string `json:"folder,omitempty"`
	Selected string `json:"selected,omitempty"`
	tag      string
}
type appOutput struct {
	Page  app.Page `json:"page"`
	Saved string   `json:"saved,omitempty"`
	Used  int      `json:"used"`
}

func (f *shopFront) cancel(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, stop := range f.running {
		if id == "" || strings.HasPrefix(name, id+":") {
			stop()
		}
	}
}
func (f *shopFront) begin(ctx context.Context, g model.Instance) (context.Context, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := g.App + ":" + g.ID
	if f.running[key] != nil || len(f.running) >= 8 {
		return nil, nil, errors.New("应用请求正在执行，请稍后重试")
	}
	child, stop := context.WithTimeout(ctx, 45*time.Second)
	f.running[key] = stop
	return child, func() { stop(); f.mu.Lock(); delete(f.running, key); f.mu.Unlock() }, nil
}
func (s *Server) eventInput(ctx context.Context, g model.Instance, m app.Manifest, v *appEvent) (app.Request, error) {
	r := app.Request{Action: v.Action, Input: v.Input, Item: v.Item}
	if !r.Valid() {
		return r, app.ErrMessage
	}
	if v.Folder == "" {
		if v.Selected != "" {
			return r, os.ErrPermission
		}
		return r, nil
	}
	if !model.Clean(v.Folder) || !s.store.Snapshot().Can(g.Principal(), v.Folder, model.Browse) {
		return r, os.ErrPermission
	}
	if m.Allows("list") {
		page, e := s.files.Page(ctx, g.Principal(), v.Folder, "", app.MaxRows)
		if e != nil {
			return r, e
		}
		for _, x := range page.Items {
			if x.Rights&model.Browse == 0 {
				continue
			}
			r.Files = append(r.Files, app.File{Name: x.Name, Size: x.Size, Directory: x.Dir, Modified: x.Modified.Unix()})
		}
		r.More = page.Next != ""
	}
	if v.Selected != "" {
		if !m.Allows("read") || path.Base(v.Selected) != v.Selected || !model.Clean(v.Folder+"/"+v.Selected) {
			return r, os.ErrPermission
		}
		f, entry, e := s.files.Read(g.Principal(), v.Folder+"/"+v.Selected)
		if e != nil {
			return r, e
		}
		defer f.Close()
		if entry.Size > app.MaxFile {
			return r, vault.ErrLimit
		}
		v.tag = entry.ETag
		r.Selected = v.Selected
		r.Content, e = io.ReadAll(io.LimitReader(f, app.MaxFile+1))
		if e != nil || len(r.Content) > app.MaxFile {
			return r, vault.ErrChanged
		}
	}
	return r, nil
}
func (s *Server) eventWrite(ctx context.Context, g model.Instance, input appEvent, w app.Write, valid func() bool) (string, error) {
	target := input.Folder + "/" + w.Name
	if input.Folder == "" || !model.Clean(target) || path.Dir(target) != input.Folder || !valid() {
		return "", os.ErrPermission
	}
	who := g.Principal()
	var tag string
	switch w.Operation {
	case "modify", "trash":
		// Even a granted program only changes the file selected in this event.
		// For unattended activity only create-new with conflict checks is allowed.
		if input.Action == "tick" || input.Selected != w.Name {
			return "", os.ErrPermission
		}
		info, e := s.files.Stat(who, target)
		if e != nil || info.Dir || !valid() || info.ETag != input.tag || input.tag == "" {
			return "", os.ErrPermission
		}
		tag = info.ETag
		if w.Operation == "trash" {
			_, e = s.files.TrashIf(who, target, tag)
			return target, e
		}
	case "create":
	default:
		return "", os.ErrPermission
	}
	_, e := s.files.Put(ctx, who, target, bytes.NewReader(w.Content), vault.WriteOptions{Limit: app.MaxFile, ETag: tag, Authorize: valid})
	return target, e
}

// Browsing is a NAS file picker, scoped to the caller and this instance.
// Only the chosen name is conveyed to an executable, and only with read.
func (s *Server) browseApp(ctx context.Context, a session, st shop.Status, data shopInput) (any, error) {
	d := s.store.Snapshot()
	g, ok := d.Instance(data.ID, a.User)
	p, present := st.Find(data.ID)
	if !ok || !present || !p.Active || g.Digest != p.Digest || data.Digest != p.Digest || !g.Enabled || !declared(g, p.Manifest) || data.Event == nil || !model.Clean(data.Event.Folder) || !d.Can(g.Principal(), data.Event.Folder, model.Browse) {
		return nil, os.ErrPermission
	}
	guarded, leave, err := s.ioGate.track(ctx, nil, data.Event.Folder)
	if err != nil {
		return nil, err
	}
	defer leave()
	kind := "any"
	if data.FoldersOnly {
		kind = "dir"
	}
	page, err := s.files.PickPage(guarded, g.Principal(), data.Event.Folder, data.Cursor, 100, kind, data.Query)
	if err != nil {
		return nil, err
	}
	if d != s.store.Snapshot() || s.alive(a) != nil {
		return nil, vault.ErrChanged
	}
	return page, nil
}
func (s *Server) appEvent(parent context.Context, a session, st shop.Status, id string, input appEvent, background bool) (out appOutput, err error) {
	d := s.store.Snapshot()
	g, ok := d.Instance(id, a.User)
	pkg, installed := st.Find(id)
	if !ok || !installed || !g.Enabled || !pkg.Active || pkg.Retained || g.User != a.User || g.Digest != pkg.Digest || d.Users[g.User].Disabled || !declared(g, pkg.Manifest) {
		return out, os.ErrPermission
	}
	owner := a.ID
	if background {
		if g.Every == 0 || !pkg.Manifest.Allows("background") || input.Action != "tick" {
			return out, os.ErrPermission
		}
		owner = "timer-" + g.ID
	} else if !app.Action(input.Action) || s.alive(a) != nil {
		return out, os.ErrPermission
	}
	ctx, finish, e := s.shop.begin(parent, g)
	if e != nil {
		return out, e
	}
	defer finish()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	changed := s.store.Changed(d)
	go func(done <-chan struct{}) {
		select {
		case <-changed:
			cancel()
		case <-done:
		}
	}(ctx.Done())
	defer func() { s.audit.result(a.User, "app", "运行应用 · "+id, input.Action, err) }()
	if input.Folder != "" {
		guarded, leave, e := s.ioGate.track(ctx, nil, input.Folder)
		if e != nil {
			return out, e
		}
		defer leave()
		ctx = guarded
	}
	valid := func() bool { return ctx.Err() == nil && d == s.store.Snapshot() && (background || s.alive(a) == nil) }
	request, e := s.eventInput(ctx, g, pkg.Manifest, &input)
	if e != nil {
		return out, e
	}
	if !valid() {
		return out, vault.ErrChanged
	}
	cmd := shop.Command{Owner: owner, Op: "run", Token: st.Token, Instance: g.ID, ID: id, Digest: g.Digest, Request: &request}
	invoke := func() (shop.Result, error) {
		if !valid() {
			return shop.Result{}, vault.ErrChanged
		}
		res, err := s.shop.service.Shop(ctx, cmd, nil)
		if err != nil {
			return res, err
		}
		if !valid() || res.Page == nil || !res.Page.Valid() {
			return res, shop.ErrChanged
		}
		return res, nil
	}
	answer, e := invoke()
	if e != nil {
		return out, e
	}
	if netreq := answer.Page.Network; netreq != nil {
		if s.demo || g.Network.Mode == "off" {
			return out, os.ErrPermission
		}
		profile, e := s.watchNetwork(ctx, cancel)
		if e != nil {
			return out, e
		}
		if !valid() {
			return out, vault.ErrChanged
		}
		request.Result, e = g.Network.Exchange(ctx, profile, pkg.Manifest, *netreq)
		s.audit.result(a.User, "app", "应用联网 · "+id, netreq.Method, e)
		if e != nil {
			return out, e
		}
		cmd.Revision = answer.Revision
		answer, e = invoke()
		if e != nil {
			return out, e
		}
		if answer.Page.Network != nil {
			return out, os.ErrPermission
		}
	}
	result := answer.Page
	out.Used = answer.Used
	if result.Write != nil {
		if !pkg.Manifest.Allows(result.Write.Operation) {
			return out, os.ErrPermission
		}
		out.Saved, e = s.eventWrite(ctx, g, input, *result.Write, valid)
		s.audit.result(a.User, "app", "应用文件 · "+id+" · "+result.Write.Operation, out.Saved, e)
		if e != nil {
			return out, e
		}
		result.Write = nil
	}
	if result.Save {
		if !valid() {
			return out, vault.ErrChanged
		}
		cmd.Op = "save"
		cmd.Request = nil
		cmd.Revision = answer.Revision
		cmd.Config = result.Config
		if _, e = s.shop.service.Shop(ctx, cmd, nil); e != nil {
			return out, e
		}
		out.Used = len(result.Config)
	}
	if !valid() {
		return out, vault.ErrChanged
	}
	if result.Notify && g.Notify && pkg.Manifest.Allows("notify") && s.inbox != nil && s.auth.allow("shop-notice:"+g.ID, 8) {
		s.inbox.Publish(notify.Event{User: a.User, Category: "app", App: "shop", Level: "blue", Title: "应用任务已完成", Detail: pkg.Manifest.Name + " 已报告完成。"})
	}
	result.Config = nil
	out.Page = *result
	return out, nil
}
func (s *Server) shopTimer(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	next := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			d := s.store.Snapshot()
			for id := range next {
				if g, ok := d.Instances[id]; !ok || !g.Enabled || g.Every == 0 {
					delete(next, id)
				}
			}
			for id, g := range d.Instances {
				if !g.Enabled || g.Every == 0 || g.App == model.TaskService || d.Users[g.User].Disabled {
					continue
				}
				if _, ok := next[id]; !ok {
					next[id] = now.Add(time.Duration(g.Every) * time.Minute)
				}
				if now.Before(next[id]) {
					continue
				}
				next[id] = now.Add(time.Duration(g.Every) * time.Minute)
				st, e := s.shopStatus(ctx)
				if e != nil {
					continue
				}
				event := appEvent{Action: "tick"}
				if len(g.Directories) > 0 {
					event.Folder = g.Directories[0].Path
				}
				_, _ = s.appEvent(ctx, session{User: g.User}, st, g.App, event, true)
				if ctx.Err() != nil {
					return
				}
			}
		}
	}
}
