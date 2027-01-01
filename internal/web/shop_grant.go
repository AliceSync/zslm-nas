package web

import (
	"context"
	"errors"
	"os"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/shop"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func accessFor(m app.Manifest) model.Access {
	var bits model.Access
	for name, b := range map[string]model.Access{"list": model.Browse, "read": model.Read, "create": model.Create, "modify": model.Write, "trash": model.Delete} {
		if m.Allows(name) {
			bits |= b
		}
	}
	// All operations traverse a selected directory. Only a declared list
	// permission allows enumeration; create-only programs get no listing.
	if bits != 0 {
		bits |= model.Browse
	}
	return bits
}
func declared(g model.Instance, m app.Manifest) bool {
	if !g.Enabled {
		return true
	}
	if g.Every != 0 && !m.Allows("background") || g.Notify && !m.Allows("notify") {
		return false
	}
	for _, v := range g.Directories {
		if v.Access&^accessFor(m) != 0 || v.Access&(model.Write|model.Delete) != 0 && v.Access&model.Read == 0 {
			return false
		}
	}
	if g.Network.Mode == "public" && !(m.Allows("http") || m.Allows("https")) {
		return false
	}
	for _, r := range g.Network.Rules {
		if !m.Allows(r.Protocol) {
			return false
		}
	}
	return true
}
func (s *Server) configureInstance(ctx context.Context, g model.Instance, p shop.Package, revision uint64) error {
	d := s.store.Snapshot()
	if d.Revision != revision {
		return vault.ErrChanged
	}
	if g.App != p.Manifest.ID || g.Digest != p.Digest || !model.Name(g.User) || !declared(g, p.Manifest) {
		return errors.New("所选权限超出包声明或版本已变化")
	}
	prev, ok := d.Instance(g.App, g.User)
	if ok {
		if g.ID != prev.ID {
			return vault.ErrChanged
		}
	} else {
		if g.ID != "" {
			return vault.ErrChanged
		}
		g.ID = secure.Random(16)
	}
	if !g.Enabled {
		g.Directories = nil
		g.Notify = false
		g.Every = 0
		g.Network = netcfg.AppNetwork{Mode: "off", Route: netcfg.Route{Mode: "inherit"}}
	}
	route := &g.Network.Route
	if ok && prev.User == g.User && route.Mode == "custom" && route.User != "" && route.Password == "" && prev.Network.Route.Proxy == route.Proxy && prev.Network.Route.User == route.User && prev.Digest == g.Digest {
		route.Password = prev.Network.Route.Password
	}
	if e := g.Network.Check(); e != nil {
		return e
	}
	if g.Enabled && g.Network.Mode != "off" && !s.demo {
		base, e := s.networkProfile(ctx)
		if e != nil {
			return e
		}
		if _, e = g.Network.Profile(base); e != nil {
			return e
		}
	}
	var paths []string
	for _, v := range g.Directories {
		if v.Access&model.Browse == 0 || !d.Can(g.UserPrincipal(v.Path), v.Path, v.Access&^model.Delete) {
			return os.ErrPermission
		}
		paths = append(paths, v.Path)
	}
	return s.files.Policy(paths, true, func(next *model.State) error {
		if next.Revision != revision {
			return vault.ErrChanged
		}
		if next.Instances == nil {
			next.Instances = map[string]model.Instance{}
		}
		next.Instances[g.ID] = g
		return next.CheckInstance(g)
	})
}

func (s *Server) releaseGrants(id string) error {
	return s.files.Policy(nil, true, func(d *model.State) error {
		for k, v := range d.Instances {
			if v.App == id {
				delete(d.Instances, k)
			}
		}
		return nil
	})
}

func (s *Server) grantInfo(g model.Instance) []model.Directory {
	var out []model.Directory
	for _, v := range g.Directories {
		effective := v
		if fi, e := s.files.Stat(g.Principal(), v.Path); e == nil && fi.Dir {
			effective.Access = s.store.Snapshot().Rights(g.UserPrincipal(v.Path), v.Path) & v.Access
		} else {
			effective.Access = 0
		}
		out = append(out, effective)
	}
	return out
}
