// Package media provides an opt-in, read-only UPnP AV media server for
// selected players on one directly connected IPv4 LAN. It never dials a
// callback URL, follows links or uses administrator rights to read content.
package media

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

const Port = "8200"

type Interface struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Network string `json:"network"`
	index   int
}
type Status struct {
	Interfaces []Interface       `json:"interfaces"`
	Share      *model.MediaGrant `json:"share"`
	Running    bool              `json:"running"`
	Discovery  bool              `json:"discovery"`
	Warning    string            `json:"warning,omitempty"`
	Revision   uint64            `json:"revision"`
}
type Controller struct {
	mu      sync.Mutex
	data    *model.Store
	files   *vault.FS
	demo    bool
	live    *server
	warning string
	closed  bool
}

func New(data *model.Store, files *vault.FS, demo bool) *Controller {
	return &Controller{data: data, files: files, demo: demo}
}
func (c *Controller) interfaces() []Interface {
	if c.demo {
		return []Interface{{Name: "演示网卡", Host: "192.168.1.20", Network: "192.168.1.0/24"}}
	}
	var list []Interface
	adapters, _ := net.Interfaces()
	for _, it := range adapters {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 || it.Flags&net.FlagMulticast == 0 {
			continue
		}
		ips, _ := it.Addrs()
		for _, raw := range ips {
			p, e := netip.ParsePrefix(raw.String())
			if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() > 30 || p.Bits() < 8 {
				continue
			}
			list = append(list, Interface{Name: it.Name, Host: p.Addr().String(), Network: p.Masked().String(), index: it.Index})
		}
	}
	return list
}
func bindTo(g model.MediaGrant, list []Interface) (Interface, error) {
	if !g.Valid() {
		return Interface{}, errors.New("请指定一个私有 IPv4 地址及 1 到 32 台不同的播放器")
	}
	for _, it := range list {
		if it.Host != g.Host {
			continue
		}
		network, e := netip.ParsePrefix(it.Network)
		if e != nil {
			break
		}
		for _, addr := range g.Clients {
			ip, e := netip.ParseAddr(addr)
			if e != nil || !network.Contains(ip) || ip == network.Addr() || !network.Contains(ip.Next()) {
				return Interface{}, errors.New("播放器须与所选地址处于同一网段，不能是网络或广播地址")
			}
		}
		return it, nil
	}
	return Interface{}, errors.New("所选内网地址或网卡不可用，请检查网卡与 DHCP 租约")
}
func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.data.Snapshot()
	v := Status{Interfaces: c.interfaces(), Share: d.Media, Revision: d.Revision, Warning: c.warning}
	if c.live != nil && d.Media != nil && c.live.share.ID == d.Media.ID {
		v.Running = true
		v.Discovery = c.live.discovery != nil
	}
	return v
}
func (c *Controller) Configure(g *model.MediaGrant, revision uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return os.ErrClosed
	}
	var paths []string
	if g != nil {
		id := secure.Random(16)
		g = &model.MediaGrant{User: g.User, Root: g.Root, Host: g.Host, Clients: slices.Clone(g.Clients), ID: id}
		if _, e := bindTo(*g, c.interfaces()); e != nil {
			return e
		}
		paths = []string{g.Root}
	}
	e := c.files.Policy(paths, true, func(d *model.State) error {
		if d.Revision != revision {
			return vault.ErrChanged
		}
		if g != nil {
			u, ok := d.Users[g.User]
			if !ok || u.Disabled || u.Role == "admin" || !d.Can(g.User, g.Root, model.Browse) {
				return errors.New("需要可浏览该目录的用户账户")
			}
		}
		d.Media = g
		return nil
	})
	if e != nil {
		return e
	}
	c.sync()
	return nil
}
func (c *Controller) Watch(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		c.mu.Lock()
		if !c.closed {
			c.sync()
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (c *Controller) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.stop()
}
func (c *Controller) stop() {
	if c.live != nil {
		c.live.stop()
		c.live = nil
	}
}
func (c *Controller) sync() {
	c.warning = ""
	d := c.data.Snapshot()
	g := d.Media
	if g == nil {
		c.stop()
		return
	}
	it, e := bindTo(*g, c.interfaces())
	if e != nil || !d.MediaCan(g.ID, g.Root, false) {
		c.stop()
		if e != nil {
			c.warning = e.Error()
		} else {
			c.warning = "共享身份已失去访问权限"
		}
		return
	}
	if c.demo {
		c.warning = "本机演示仅保存共享配置，未监听网络端口"
		return
	}
	if c.live != nil {
		if c.live.share.ID == g.ID && c.live.index == it.index && !c.live.failed.Load() && c.live.discovery != nil {
			return
		}
		c.stop()
	}
	lis, e := net.Listen("tcp4", net.JoinHostPort(g.Host, Port))
	if e != nil {
		c.warning = "无法监听所选地址的 TCP 8200 端口，稍后会重试"
		return
	}
	srv := newServer(c.data, c.files, *g)
	srv.index = it.index
	srv.http = &http.Server{Handler: srv, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 12 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8 << 10}
	srv.discovery, e = startDiscovery(*g, it.index)
	if e != nil {
		c.warning = "SSDP 发现不可用，请检查 UDP 1900 和网卡的组播设置"
	}
	c.live = srv
	go func() {
		if e := srv.http.Serve(lis); e != nil && !errors.Is(e, http.ErrServerClosed) {
			srv.failed.Store(true)
		}
	}()
}
func (s *server) stop() {
	if s.discovery != nil {
		s.discovery.close()
	}
	if s.http != nil {
		_ = s.http.Close()
	}
}
func uuid(g model.MediaGrant) string {
	id := g.ID
	return "uuid:" + strings.Join([]string{id[:8], id[8:12], "4" + id[13:16], "a" + id[17:20], id[20:]}, "-")
}
