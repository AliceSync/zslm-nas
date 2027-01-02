package web

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

type shopFront struct {
	service shop.Transport
	edits   sync.Mutex
	mu      sync.Mutex
	running map[string]context.CancelFunc
}
type shopView struct {
	shop.Status
	Revision     uint64              `json:"revision"`
	Manage       bool                `json:"manage"`
	Fingerprints map[string]string   `json:"fingerprints,omitempty"`
	Users        []string            `json:"users,omitempty"`
	Homes        map[string][]string `json:"homes,omitempty"`
	Instances    []model.Instance    `json:"instances,omitempty"`
}
type shopInput struct {
	Action      string          `json:"action"`
	ID          string          `json:"id"`
	Digest      string          `json:"digest"`
	Token       string          `json:"token"`
	Trust       shop.Key        `json:"trust"`
	Source      shop.Source     `json:"source"`
	Approval    string          `json:"approval"`
	Accept      bool            `json:"accept"`
	Candidate   bool            `json:"candidate"`
	Auto        bool            `json:"auto"`
	Revision    uint64          `json:"revision"`
	Grant       *model.Instance `json:"grant"`
	User        string          `json:"user"`
	Value       *savedConfig    `json:"value"`
	Event       *appEvent       `json:"event"`
	Cursor      string          `json:"cursor"`
	Query       string          `json:"query"`
	FoldersOnly bool            `json:"foldersOnly"`
}
type savedConfig struct {
	App    string `json:"app"`
	User   string `json:"user"`
	Schema int    `json:"schema"`
	Digest string `json:"digest"`
	State  []byte `json:"state"`
}

func (s *Server) shopStatus(ctx context.Context) (shop.Status, error) {
	if s.shop.service == nil {
		return shop.Status{}, shop.ErrOffline
	}
	out, e := s.shop.service.Shop(ctx, shop.Command{Op: "status"}, nil)
	if e != nil {
		return shop.Status{}, e
	}
	if out.Status == nil {
		return shop.Status{}, shop.ErrOffline
	}
	return *out.Status, nil
}
func (s *Server) describeStore(st shop.Status, user string, manage bool) shopView {
	d := s.store.Snapshot()
	v := shopView{Revision: d.Revision, Manage: manage}
	if manage {
		v.Status = st
		v.Fingerprints = make(map[string]string)
		for _, key := range st.Keys {
			v.Fingerprints[key.Public] = gnapp.Fingerprint(key.Public)
		}
		v.Homes = map[string][]string{}
		for u, a := range d.Users {
			if !a.Disabled {
				v.Users = append(v.Users, u)
				v.Homes[u] = d.Homes(u)
			}
		}
		slices.Sort(v.Users)
	} else {
		v.Token = st.Token
	}
	for _, g := range d.Instances {
		pkg, ok := st.Find(g.App)
		if !ok || g.App == model.TaskService {
			continue
		}
		if !manage {
			if g.User != user || pkg.Digest != g.Digest || !g.Enabled || !pkg.Active || pkg.Retained {
				continue
			}
			pkg.Previous = nil
			pkg.Data = ""
			v.Packages = append(v.Packages, pkg)
			g.Network = netcfg.AppNetwork{Mode: g.Network.Mode}
		}
		v.Instances = append(v.Instances, g.Redacted())
	}
	slices.SortFunc(v.Instances, func(a, b model.Instance) int { return strings.Compare(a.App+":"+a.User, b.App+":"+b.User) })
	return v
}
func (s *Server) shopAPI(w http.ResponseWriter, r *http.Request, a session) (out any, err error) {
	manage := a.Admin && a.Scope == "" && remoteLease(r) == nil
	if r.Method == "GET" {
		st, e := s.shopStatus(r.Context())
		if e != nil {
			return nil, e
		}
		return s.describeStore(st, a.User, manage), nil
	}
	if s.shop.service == nil || s.alive(a) != nil {
		return nil, os.ErrPermission
	}
	var data shopInput
	var payload io.Reader
	if r.Method == "PUT" {
		if !manage || r.ContentLength > int64(app.MaxBundle) || strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/octet-stream" {
			return nil, os.ErrPermission
		}
		data.Action = "preview"
		data.Token = r.Header.Get("X-Store-Revision")
		payload = http.MaxBytesReader(w, r.Body, int64(app.MaxBundle))
	} else {
		limit := int64(96 << 10)
		if manage {
			limit = 1 << 20
		}
		if secure.Decode(http.MaxBytesReader(w, r.Body, limit), &data) != nil {
			return nil, errors.New("无效的应用操作")
		}
	}
	read := data.Action == "run" || data.Action == "browse"
	if !manage && !read {
		return nil, os.ErrPermission
	}
	if !read {
		if !s.shop.edits.TryLock() {
			return nil, errors.New("已有应用管理操作，请稍后重试")
		}
		defer s.shop.edits.Unlock()
	}
	ctx := r.Context()
	st, e := s.shopStatus(ctx)
	if e != nil {
		return nil, e
	}
	if !secure.Same(st.Token, data.Token) {
		return nil, shop.ErrChanged
	}
	if data.Action == "browse" {
		return s.browseApp(ctx, a, st, data)
	}
	if data.Action == "run" {
		if data.Event == nil || !app.Action(data.Event.Action) {
			return nil, app.ErrMessage
		}
		return s.appEvent(ctx, a, st, data.ID, *data.Event, false)
	}
	c := shop.Command{Op: data.Action, ID: data.ID, Digest: data.Digest, Owner: a.ID, Key: data.Trust, Source: data.Source, Token: st.Token, Accept: data.Accept, Candidate: data.Candidate, Auto: data.Auto, Approval: data.Approval}
	if data.Action == "fingerprint" {
		hash := gnapp.Fingerprint(data.Trust.Public)
		if hash == "" {
			return nil, shop.ErrTrust
		}
		return map[string]string{"hash": hash}, nil
	}
	if data.Action == "effective" {
		g, ok := s.store.Snapshot().Instance(data.ID, data.User)
		if !ok || g.App == model.TaskService || !g.Enabled {
			return nil, shop.ErrChanged
		}
		return s.grantInfo(g), nil
	}
	if !app.Action(data.Action) || data.ID != "" && !app.ID(data.ID) || data.Grant != nil && !model.Name(data.Grant.User) {
		return nil, os.ErrPermission
	}
	what := data.ID
	if data.Grant != nil {
		what += " · " + data.Grant.User
	}
	defer func() { s.audit.result(a.User, ip(r), "应用商店 · "+data.Action, what, err) }()
	switch data.Action {
	case "grant":
		p, ok := st.Find(data.ID)
		if !ok || p.Retained || p.Digest != data.Digest || !st.Trusted(p.Manifest, p.Digest) || data.Grant == nil {
			return nil, shop.ErrChanged
		}
		s.shop.cancel(data.ID)
		if e = s.configureInstance(ctx, *data.Grant, p, data.Revision); e != nil {
			return nil, e
		}
		return s.describeStore(st, a.User, true), nil
	case "backup", "restore":
		return s.appBackup(ctx, st, data, a)
	case "sync", "online":
		if !st.Source.Valid() || s.demo {
			return nil, errors.New("请先核对目录地址和签名公钥")
		}
		address, limit := st.Source.URL, int64(app.MaxCatalog)
		if data.Action == "online" {
			offer, e := st.Available(data.Digest)
			if e != nil {
				return nil, e
			}
			c.Op = "preview"
			address = st.Source.Address(offer)
			limit = int64(offer.Size)
			what = offer.Manifest.ID
		}
		var done context.CancelFunc
		ctx, done = context.WithTimeout(ctx, 4*time.Minute)
		defer done()
		profile, e := s.watchNetwork(ctx, done)
		if e != nil {
			return nil, e
		}
		resp, e := s.shopDownload(ctx, profile, st.Source, address, limit)
		if e != nil {
			return nil, e
		}
		defer resp.Close()
		payload = io.LimitReader(resp, limit+1)
	case "preview":
		if r.Method != "PUT" {
			return nil, os.ErrPermission
		}
	case "install", "revoke", "rollback", "stop", "uninstall", "purge":
		if !data.Accept {
			return nil, errors.New("请确认应用变更")
		}
		if data.Action == "revoke" {
			s.shop.cancel("")
		} else {
			s.shop.cancel(data.ID)
		}
	case "trust", "source":
		if !data.Accept {
			return nil, errors.New("请独立核对信任来源")
		}
	case "start", "auto":
	default:
		return nil, os.ErrPermission
	}
	if e = s.alive(a); e != nil {
		return nil, e
	}
	reply, e := s.shop.service.Shop(ctx, c, payload)
	if e != nil {
		return nil, e
	}
	if reply.Review != nil {
		what = reply.Review.Manifest.ID
		return reply.Review, nil
	}
	if reply.Status == nil {
		return nil, shop.ErrState
	}
	if c.Op == "purge" {
		if e = s.releaseGrants(c.ID); e != nil {
			return nil, e
		}
	}
	if e = s.suspendStale(*reply.Status); e != nil {
		return nil, e
	}
	return s.describeStore(*reply.Status, a.User, true), nil
}

func (s *Server) shopDownload(ctx context.Context, profile netcfg.Profile, src shop.Source, address string, limit int64) (io.ReadCloser, error) {
	p := profile.For(netcfg.Catalog)
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) { return src.Dial(ctx, p, addr) }}
	cli := http.Client{Transport: transport, Timeout: 4 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "GET", address, nil)
	if e != nil {
		return nil, shop.ErrTrust
	}
	req.Header.Set("User-Agent", "ZSLM-NAS-Catalog")
	res, e := cli.Do(req)
	if e != nil {
		return nil, errors.New("应用源连接失败，请检查证书、代理、DNS 与地址")
	}
	if res.StatusCode != 200 || res.ContentLength > limit || res.Header.Get("Content-Encoding") != "" {
		res.Body.Close()
		return nil, errors.New("应用源响应异常、重定向或文件过大")
	}
	return res.Body, nil
}
func (s *Server) appBackup(ctx context.Context, st shop.Status, v shopInput, a session) (any, error) {
	g, ok := s.store.Snapshot().Instance(v.ID, v.User)
	pkg, found := st.Find(v.ID)
	if !ok || !found || pkg.Digest != v.Digest {
		return nil, shop.ErrChanged
	}
	c := shop.Command{ID: v.ID, Instance: g.ID, Digest: v.Digest, Op: "backup", Owner: a.ID, Token: st.Token}
	state, e := s.shop.service.Shop(ctx, c, nil)
	if e != nil {
		return nil, e
	}
	if v.Action == "backup" {
		return savedConfig{v.ID, g.User, pkg.Manifest.Schema, v.Digest, state.Config}, nil
	}
	if !v.Accept || v.Value == nil || v.Value.App != v.ID || v.Value.Schema != pkg.Manifest.Schema || v.Value.Digest != v.Digest || v.Value.User != g.User {
		return nil, errors.New("请核对应用版本、用户和数据格式")
	}
	c.Op = "restore"
	c.Accept = true
	c.Revision = state.Revision
	c.Config = v.Value.State
	if _, e = s.shop.service.Shop(ctx, c, nil); e != nil {
		return nil, e
	}
	return success, nil
}
func (s *Server) suspendStale(st shop.Status) error {
	stale := func(g model.Instance) bool {
		if g.App == model.TaskService {
			return false
		}
		p, ok := st.Find(g.App)
		return !ok || p.Retained || !st.Trusted(p.Manifest, p.Digest) || g.Digest != p.Digest
	}
	for _, g := range s.store.Snapshot().Instances {
		if stale(g) && g.Enabled {
			return s.files.Policy(nil, true, func(d *model.State) error {
				for k, n := range d.Instances {
					if stale(n) {
						if _, ok := st.Find(n.App); !ok {
							delete(d.Instances, k)
							continue
						}
						n.Enabled = false
						n.Every = 0
						d.Instances[k] = n
					}
				}
				return nil
			})
		}
	}
	return nil
}
