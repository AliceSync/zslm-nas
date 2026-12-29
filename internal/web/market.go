package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/market"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func (s *Server) market(ctx context.Context, v market.Request) (market.Reply, error) {
	out, e := s.host.Do(ctx, host.Request{Op: "market", Market: &v})
	if e != nil {
		return market.Reply{}, e
	}
	if out.Market == nil {
		return market.Reply{}, errors.New("应用服务未就绪")
	}
	return *out.Market, nil
}

type storeInfo struct {
	Retained  []market.Retained         `json:"retained,omitempty"`
	Suspended []string                  `json:"suspended,omitempty"`
	Schedules map[string]scheduleStatus `json:"schedules,omitempty"`
	Apps      []market.Listing          `json:"apps"`
	Grants    map[string]model.AppGrant `json:"grants"`
	Keys      map[string]string         `json:"keys,omitempty"`
	Revision  uint64                    `json:"revision"`
}

func (s *Server) storeInfo(ctx context.Context, a session) (storeInfo, error) {
	list, e := s.market(ctx, market.Request{Action: "list"})
	if e != nil {
		return storeInfo{}, e
	}
	data := s.store.Snapshot()
	info := storeInfo{Apps: []market.Listing{}, Grants: map[string]model.AppGrant{}, Revision: data.Revision}
	if a.Admin {
		info.Keys = map[string]string{}
		info.Schedules = map[string]scheduleStatus{}
		for _, key := range list.Keys {
			info.Keys[gnapp.Fingerprint(key)] = key
		}
		for _, key := range list.Suspended {
			info.Suspended = append(info.Suspended, gnapp.Fingerprint(key))
		}
		info.Apps = list.Apps
		info.Retained = list.Retained
	}
	for _, v := range list.Apps {
		if v.Installed == nil {
			continue
		}
		g, ok := data.Apps[v.ID]
		if !ok || !data.AppAllowed(a.User, v.ID, v.Installed.Digest) {
			continue
		}
		if a.Admin && g.Every != 0 {
			if st := s.schedules.status(v.ID, g); st.Generation != "" {
				info.Schedules[v.ID] = st
			}
		}
		if !a.Admin {
			if !v.Enabled {
				continue
			}
			g.Users = nil
			g.Groups = nil
			g.Generation = ""
			if g.RunAs != a.User {
				g.RunAs = ""
				g.Every = 0
			}
			if g.Source != "" && !data.Can(a.User, g.Source, model.Browse) {
				g.Source = ""
				g.Read = false
			}
			if g.Output != "" && !data.Can(a.User, g.Output, model.Browse|model.Create) {
				g.Output = ""
			}
			v.Location = market.Location{}
			v.Package = *v.Installed
			v.Update = false
			info.Apps = append(info.Apps, v)
		}
		info.Grants[v.ID] = g
	}
	return info, nil
}

type storeChange struct {
	Location market.Location `json:"location"`
	Action   string          `json:"action"`
	ID       string          `json:"id"`
	Confirm  string          `json:"confirm"`
	Key      string          `json:"key"`
	Path     string          `json:"path"`
	Digest   string          `json:"digest"`
	Grant    model.AppGrant  `json:"grant"`
	Revision uint64          `json:"revision"`
}

func (s *Server) bundle(ctx context.Context, in storeChange, a session) (any, error) {
	if !strings.HasSuffix(in.Path, ".gnapp") {
		return nil, errors.New("请选择 .gnapp 文件")
	}
	f, v, e := s.files.Read(a.User, in.Path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if v.Size > int64(gnapp.MaxBundle) {
		return nil, vault.ErrLimit
	}
	if in.Action == "inspect" {
		b, e := gnapp.Read(f)
		if e != nil {
			return nil, e
		}
		if in.Digest != "" && strings.ToLower(in.Digest) != gnapp.Hash(b) {
			return nil, errors.New("文件与预期的 SHA-256 不一致，请停止导入并核对来源")
		}
		manifest, _, e := gnapp.Verify(b)
		if e != nil {
			return nil, e
		}
		return map[string]any{"package": manifest, "fingerprint": gnapp.Fingerprint(manifest.Key), "digest": gnapp.Hash(b)}, nil
	}
	importer, ok := s.host.(host.Importer)
	if !ok || !secure.Hex(in.Digest, 32) {
		return nil, os.ErrPermission
	}
	_, e = importer.ImportPackage(ctx, in.Digest, f)
	return success, e
}
func (s *Server) grant(ctx context.Context, in storeChange, a session) error {
	data, e := s.storeInfo(ctx, a)
	if e != nil {
		return e
	}
	var p *market.Package
	for _, v := range data.Apps {
		if v.ID == in.ID {
			p = v.Installed
			break
		}
	}
	if p == nil || p.Digest != in.Digest || data.Revision != in.Revision {
		return vault.ErrChanged
	}
	g := in.Grant
	if g.Source != "" && !slices.Contains(p.Permissions, "list") || g.Read && !slices.Contains(p.Permissions, "read") || g.Output != "" && !slices.Contains(p.Permissions, "create") {
		return errors.New("授权超出应用声明的权限")
	}
	if g.RunAs != "" || g.Every != 0 {
		if !slices.Contains(p.Permissions, "background") {
			return errors.New("此应用未声明后台权限")
		}
		if g.Source != "" && !s.store.Snapshot().Can(g.RunAs, g.Source, model.Browse) {
			return errors.New("运行用户需要该目录及所有上级的浏览权限")
		}
		if p.ID == "gn-watch" && g.Source == "" {
			return errors.New("潮汐巡检需要指定列表范围")
		}
	}
	var paths []string
	for _, v := range []string{g.Source, g.Output} {
		if v != "" {
			if !model.Clean(v) || v == "/" {
				return vault.ErrPath
			}
			paths = append(paths, v)
		}
	}
	g.Digest = p.Digest
	g.Generation = secure.Random(16)
	if _, e = s.market(ctx, market.Request{Action: "flush", ID: p.ID, Digest: p.Digest}); e != nil {
		return e
	}
	return s.files.Policy(paths, true, func(d *model.State) error {
		if d.Revision != in.Revision {
			return vault.ErrChanged
		}
		if d.Apps == nil {
			d.Apps = map[string]model.AppGrant{}
		}
		d.Apps[p.ID] = g
		return nil
	})
}
func (s *Server) storeAPI(w http.ResponseWriter, r *http.Request, a session) (result any, err error) {
	if r.Method == "GET" {
		s.marketMu.RLock()
		defer s.marketMu.RUnlock()
		return s.storeInfo(r.Context(), a)
	}
	if !a.Admin {
		return nil, os.ErrPermission
	}
	var in storeChange
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	if in.Action != "inspect" {
		if e := s.alive(a); e != nil {
			return nil, e
		}
	}
	s.marketMu.Lock()
	defer s.marketMu.Unlock()
	if _, ok := s.valid(a.ID, false); !ok {
		return nil, errExpired
	}
	defer func() {
		target := strings.TrimSpace(in.ID + " " + in.Path)
		switch in.Action {
		case "trust", "untrust", "suspend", "restore":
			target = gnapp.Fingerprint(in.Key)
		}
		s.audit.record(a.User, ip(r), "应用商店 · "+in.Action, target, err == nil)
	}()
	ctx := r.Context()
	switch in.Action {
	case "inspect", "import":
		return s.bundle(ctx, in, a)
	case "tick":
		return success, s.runSchedule(ctx, in.ID, in.Digest, time.Now())
	case "grant":
		return success, s.grant(ctx, in, a)
	case "move-data", "return-data":
		if s.store.Snapshot().Revision != in.Revision {
			return nil, vault.ErrChanged
		}
		_, err := s.market(ctx, market.Request{Action: in.Action, ID: in.ID, Digest: in.Digest, Location: in.Location})
		return success, err
	case "trust", "untrust", "suspend", "restore", "forget", "install", "uninstall", "start", "stop":
	default:
		return nil, os.ErrPermission
	}
	// Installation, replacement and removal always invalidate the former grant.
	// If there is a crash between the two stores, the generation/digest binding
	// leaves a newly installed program disabled and without authority.
	if in.Action == "install" && !slices.Contains([]string{"", "read", "write", "none"}, in.Grant.Private) {
		return nil, os.ErrPermission
	}
	if in.Action == "start" && !s.store.Snapshot().AppAllowed(a.User, in.ID, in.Digest) {
		return nil, errors.New("请先完成使用授权")
	}
	_, e := s.market(ctx, market.Request{Action: in.Action, ID: in.ID, Confirm: in.Confirm, Key: in.Key, Digest: in.Digest})
	if e != nil {
		return nil, e
	}
	if in.Action == "install" || in.Action == "uninstall" {
		e = s.files.Policy(nil, false, func(d *model.State) error {
			delete(d.Apps, in.ID)
			if in.Action == "install" {
				if d.Apps == nil {
					d.Apps = map[string]model.AppGrant{}
				}
				d.Apps[in.ID] = model.AppGrant{Private: in.Grant.Private, Digest: in.Digest, Generation: secure.Random(16)}
			}
			return nil
		})
	}
	return success, e
}

type appAction struct {
	ID       string `json:"id"`
	Digest   string `json:"digest"`
	Action   string `json:"action"`
	Item     string `json:"item"`
	Input    string `json:"input"`
	Source   string `json:"source"`
	Selected string `json:"selected"`
	Output   string `json:"output"`
}

func (s *Server) runApp(w http.ResponseWriter, r *http.Request, a session) (result any, err error) {
	var in appAction
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	s.marketMu.RLock()
	defer s.marketMu.RUnlock()
	state := s.store.Snapshot()
	if !state.AppAllowed(a.User, in.ID, in.Digest) {
		return nil, os.ErrPermission
	}
	g := state.Apps[in.ID]
	defer func() { s.audit.record(a.User, ip(r), "应用 · "+in.ID+" · "+in.Action, in.Output, err == nil) }()
	if in.Action == "tick" || in.Action == "ping" {
		return nil, os.ErrPermission
	}
	req := gnapp.Request{App: in.ID, User: a.User, Action: in.Action, Item: in.Item, Input: in.Input}
	if req.Validate() != nil {
		return nil, gnapp.ErrResponse
	}
	var entries []vault.Entry
	if in.Source != "" {
		if g.Source == "" || !model.Clean(in.Source) || !model.Under(g.Source, in.Source) {
			return nil, os.ErrPermission
		}
		page, e := s.files.Page(r.Context(), a.User, in.Source, "", 256)
		if e != nil {
			return nil, e
		}
		entries = page.Items
		req.More = page.Next != ""
		for _, v := range page.Items {
			req.Files = append(req.Files, gnapp.Entry{Name: v.Name, Dir: v.Dir, Size: v.Size, Modified: v.Modified.Unix()})
		}
	}
	if in.Selected != "" {
		if !g.Read || !model.Clean(in.Selected) || !model.Under(g.Source, in.Selected) {
			return nil, os.ErrPermission
		}
		f, v, e := s.files.Read(a.User, in.Selected)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		if v.Size > gnapp.MaxFile {
			return nil, errors.New("应用仅可读取 256 KiB 以内的文件")
		}
		req.Selected = v.Name
		req.Content, e = io.ReadAll(io.LimitReader(f, gnapp.MaxFile+1))
		if e != nil {
			return nil, e
		}
	}
	if in.Action == "export" {
		if g.Output == "" || !model.Clean(in.Output) || path.Dir(in.Output) != g.Output || !strings.HasSuffix(in.Output, ".txt") || !state.Can(a.User, in.Output, model.Create) || !state.Can(a.User, g.Output, model.Browse|model.Create) {
			return nil, errors.New("请指定授权输出目录内的新 .txt 文件")
		}
	} else if in.Output != "" {
		return nil, os.ErrPermission
	}
	allowed := func() bool {
		d := s.store.Snapshot()
		if !d.AppAllowed(a.User, in.ID, in.Digest) || d.Apps[in.ID].Generation != g.Generation {
			return false
		}
		if _, ok := s.valid(a.ID, false); !ok {
			return false
		}
		if in.Selected != "" && !d.Can(a.User, in.Selected, model.Browse|model.Read) {
			return false
		}
		if in.Source != "" {
			if !d.Can(a.User, in.Source, model.Browse) {
				return false
			}
			for _, f := range req.Files {
				if !d.Can(a.User, path.Join(in.Source, f.Name), model.Browse) {
					return false
				}
			}
		}
		return true
	}
	if !allowed() {
		return nil, os.ErrPermission
	}
	out, e := s.market(r.Context(), market.Request{Action: "call", ID: in.ID, Digest: in.Digest, Generation: g.Generation, Private: g.Private, Call: &req})
	if e != nil {
		return nil, e
	}
	p := out.Page
	if p == nil || p.Validate() != nil || p.SaveConfig || len(p.Config) != 0 || p.Save || len(p.Data) > 0 || !allowed() {
		return nil, os.ErrPermission
	}
	tracks, err := mediaEntries(p, entries, a.User, s.store.Snapshot())
	if err != nil {
		return nil, err
	}
	if len(p.Export) > 0 {
		if in.Action != "export" || g.Output == "" {
			return nil, os.ErrPermission
		}
		if _, e = s.files.Put(r.Context(), a.User, in.Output, bytes.NewReader(p.Export), vault.WriteOptions{Limit: gnapp.MaxFile, Authorize: allowed}); e != nil {
			return nil, e
		}
		p.Export = nil
	} else if in.Action == "export" {
		return nil, errors.New("应用未提供导出内容")
	}
	if p.Notify && allowed() {
		s.appNotification(a.User, in.ID)
	}
	return struct {
		*gnapp.Page
		Tracks []vault.Entry `json:"tracks,omitempty"`
	}{p, tracks}, nil
}

// Links from an app are only hints. Resolve each one against records taken
// from the caller's ACL-filtered listing. Paths, rights and ETags never
// come from the app. Every byte request still goes through /api/content.
func mediaEntries(p *gnapp.Page, entries []vault.Entry, user string, d *model.State) ([]vault.Entry, error) {
	listed := make(map[string]vault.Entry, len(entries))
	for _, v := range entries {
		if !v.Dir {
			listed[v.Name] = v
		}
	}
	var tracks []vault.Entry
	seen := map[string]bool{}
	for _, row := range p.Rows {
		if row.Media == "" || seen[row.Media] {
			continue
		}
		v, ok := listed[row.Media]
		if !ok {
			return nil, os.ErrPermission
		}
		if v.Rights&model.Read == 0 || !d.Can(user, v.Path, model.Read|model.Browse) {
			continue
		}
		seen[row.Media] = true
		tracks = append(tracks, v)
	}
	return tracks, nil
}
