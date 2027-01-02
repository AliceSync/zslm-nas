// Package shop is the local GNAPP/2 service. The root service owns trusted
// keys and sealed programs. It has no registry HTTP client or NAS file API.
// Browser clients never supply systemd options, commands or host filenames.
package shop

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

const ExampleSource = "https://raw.githubusercontent.com/AliceSync/zslm-nas-apps/main/catalog.json"
const (
	MaxApps      = 64
	MaxInstances = 512
)

var (
	ErrTrust   = errors.New("未信任该用途的公钥，或发行者、包已被吊销")
	ErrChanged = errors.New("应用、信任设置或预览已变化，请重新核对")
	ErrState   = errors.New("应用状态记录异常，已停止本次操作")
	ErrOffline = errors.New("应用未启用、未通过检查或当前不可用")
	ErrLimit   = errors.New("已达到应用数量、配置或系统空间上限")
	ErrRuntime = errors.New("应用隔离运行失败，请检查资源限制与服务日志")
)

type Key struct {
	Role   string `json:"role"`
	Name   string `json:"name"`
	Public string `json:"public"`
}
type Source struct {
	URL string `json:"url"`
	Key string `json:"key"`
	LAN bool   `json:"lan,omitempty"`
}

func (s Source) Valid() bool {
	u, e := url.Parse(s.URL)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || strings.ContainsAny(s.URL, "#%\\ \n\r\t") || !strings.HasSuffix(u.Path, "/catalog.json") || len(s.URL) > 420 || gnapp.Fingerprint(s.Key) == "" {
		return false
	}
	h := u.Hostname()
	if !netcfg.Host(h) || u.Port() != "" && (!netcfg.Port(u.Port()) || u.Port() == "22") || strings.HasSuffix(u.Host, ":") || strings.Contains(u.Path, "//") || strings.Contains(u.Path, "/../") || strings.Contains(u.Path, "/./") {
		return false
	}
	if ip, e := netip.ParseAddr(h); e == nil && !netcfg.Public(ip) && !(s.LAN && ip.IsPrivate()) {
		return false
	}
	return true
}
func (s Source) Address(o app.Offer) string {
	return strings.TrimSuffix(s.URL, "catalog.json") + o.File()
}

// An explicit private mirror may resolve to LAN addresses but never a host
// interface, loopback, link-local, multicast or infrastructure service.
func (s Source) Dial(ctx context.Context, p netcfg.Profile, address string) (net.Conn, error) {
	u, e := url.Parse(s.URL)
	if e != nil || !s.Valid() {
		return nil, netcfg.ErrPolicy
	}
	h, port, e := net.SplitHostPort(address)
	want := u.Port()
	if want == "" {
		want = "443"
	}
	if e != nil || port != want || !strings.EqualFold(h, u.Hostname()) {
		return nil, netcfg.ErrPolicy
	}
	if h == "raw.githubusercontent.com" && port == "443" && !s.LAN {
		return p.DialRelease(ctx, address)
	}
	local, e := net.InterfaceAddrs()
	if e != nil {
		return nil, netcfg.ErrPolicy
	}
	return p.DialChecked(ctx, address, func(a netip.Addr) bool {
		for _, v := range local {
			if n, e := netip.ParsePrefix(v.String()); e == nil && a == n.Addr().Unmap() {
				return false
			}
		}
		return netcfg.Public(a) || s.LAN && a.IsPrivate()
	})
}

type Build struct {
	Location  Location     `json:"location,omitzero"`
	Manifest  app.Manifest `json:"manifest"`
	Digest    string       `json:"digest"`
	Installed time.Time    `json:"installed"`
	Data      string       `json:"data"`
}
type Package struct {
	Build
	Previous *Build `json:"previous,omitempty"`
	Auto     bool   `json:"auto"`
	Active   bool   `json:"active"`
	Retained bool   `json:"retained"`
	Warning  string `json:"warning,omitempty"`
}
type Review struct {
	Build
	Approval        string    `json:"approval"`
	Expires         time.Time `json:"expires"`
	PreviousVersion string    `json:"previousVersion,omitempty"`
	Added           []string  `json:"added,omitempty"`
	Candidate       bool      `json:"candidate"`
	Online          bool      `json:"online"`
}
type Status struct {
	Token           string       `json:"token"`
	Keys            []Key        `json:"keys,omitempty"`
	RevokedKeys     []string     `json:"revokedKeys,omitempty"`
	RevokedPackages []string     `json:"revokedPackages,omitempty"`
	Source          Source       `json:"source"`
	Catalog         *app.Catalog `json:"catalog,omitempty"`
	Cached          time.Time    `json:"cached,omitzero"`
	Expired         bool         `json:"expired"`
	Packages        []Package    `json:"packages,omitempty"`
	Demo            bool         `json:"demo,omitempty"`
}

func (s Status) Find(id string) (Package, bool) {
	for _, v := range s.Packages {
		if v.Manifest.ID == id {
			return v, true
		}
	}
	return Package{}, false
}
func (s Status) Available(digest string) (app.Offer, error) {
	if s.Catalog != nil && !s.Expired {
		for _, o := range s.Catalog.Items {
			if o.Digest == digest && s.Trusted(o.Manifest, o.Digest) {
				return o, nil
			}
		}
	}
	return app.Offer{}, ErrTrust
}
func (s Status) Trusted(m app.Manifest, digest string) bool {
	if slices.Contains(s.RevokedPackages, digest) || slices.Contains(s.RevokedKeys, gnapp.Fingerprint(m.Key)) {
		return false
	}
	return slices.ContainsFunc(s.Keys, func(k Key) bool { return k.Role == "publisher" && k.Public == m.Key && k.Name == m.Publisher })
}

type Command struct {
	Op        string       `json:"op"`
	Owner     string       `json:"owner,omitempty"`
	Token     string       `json:"token,omitempty"`
	ID        string       `json:"id,omitempty"`
	Digest    string       `json:"digest,omitempty"`
	Key       Key          `json:"key,omitzero"`
	Source    Source       `json:"source,omitzero"`
	Approval  string       `json:"approval,omitempty"`
	Candidate bool         `json:"candidate,omitempty"`
	Accept    bool         `json:"accept,omitempty"`
	Auto      bool         `json:"auto,omitempty"`
	Instance  string       `json:"instance,omitempty"`
	Request   *app.Request `json:"request,omitempty"`
	Config    []byte       `json:"config,omitempty"`
	Revision  string       `json:"revision,omitempty"`
}
type Result struct {
	Status   *Status   `json:"status,omitempty"`
	Review   *Review   `json:"review,omitempty"`
	Page     *app.Page `json:"page,omitempty"`
	Config   []byte    `json:"config,omitempty"`
	Revision string    `json:"revision,omitempty"`
	Used     int       `json:"used,omitempty"`
}

// Transport is a separate, bounded endpoint. The generic host action route
// has no way to sign, upload or execute an application.
type Transport interface {
	Shop(context.Context, Command, io.Reader) (Result, error)
}
