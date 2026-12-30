package model

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Share names a directory, not a Linux or NAS account. Digest never appears
// in a public reply. Changing authority issues a new ID, invalidating already
// opened WebDAV requests. Each native protocol has one LAN listener.
type Share struct {
	ID       string    `json:"id"`
	Protocol string    `json:"protocol"`
	Name     string    `json:"name"`
	Root     string    `json:"root"`
	Host     string    `json:"host,omitempty"`
	Clients  []string  `json:"clients,omitempty"`
	Mode     string    `json:"mode"`
	Guest    bool      `json:"guest"`
	Enabled  bool      `json:"enabled"`
	Digest   string    `json:"digest,omitempty"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires,omitzero"`
}

func (g Share) Login() string     { return "zs_" + g.Name }
func (g Share) Principal() string { return "export:" + g.ID }
func (g Share) Active(now time.Time) bool {
	return g.Enabled && (g.Expires.IsZero() || !now.Before(g.Created) && now.Before(g.Expires))
}
func (g Share) Permits(addr string) bool {
	return len(g.Clients) == 0 && !g.Guest && g.Protocol == "webdav" || slices.Contains(g.Clients, addr)
}
func NativeShare(service string) bool {
	return service == "smb" || service == "ftp" || service == "nfs"
}

var ftpVerifier = regexp.MustCompile(`^\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86}$`)

func ValidFTPVerifier(s string) bool { return ftpVerifier.MatchString(s) }

func (g Share) Check() error {
	if !secure.Hex(g.ID, 16) || !Name(g.Name) || len(g.Name) > 24 || slices.Contains([]string{"global", "homes", "printers", "ipc", "root", "anonymous", "ftp", "admin", "nobody"}, g.Name) {
		return errors.New("共享名称请使用 1 至 24 个小写字母、数字、下划线或短横线，以字母开头并避开保留名称")
	}
	if !Clean(g.Root) || path.Dir(g.Root) == "/" || strings.Contains(g.Root, "/.zfs/") || path.Base(g.Root) == ".zfs" {
		return errors.New("请选择存储池中的具体目录，不可共享整池或系统目录")
	}
	if g.Created.IsZero() || !g.Expires.IsZero() && (g.Protocol != "webdav" || g.Expires.Sub(g.Created) <= 0 || g.Expires.Sub(g.Created) > 365*24*time.Hour) {
		return errors.New("共享有效期无效")
	}
	if g.Mode != "read" && (g.Guest || g.Protocol != "webdav" || g.Mode != "submit" && g.Mode != "write") {
		return errors.New("此协议或访客模式仅允许只读访问")
	}
	switch g.Protocol {
	case "webdav":
		if g.Host != "" {
			return errors.New("WebDAV 使用本机 HTTPS 入口")
		}
	case "smb", "ftp", "nfs":
		if !PrivateIPv4(g.Host) {
			return errors.New("请选择本机内网 IPv4 地址")
		}
		if g.Protocol == "nfs" && !g.Guest {
			return errors.New("NFS 使用内网客户端地址授权")
		}
	default:
		return errors.New("不支持的共享协议")
	}
	if len(g.Clients) > 32 || len(g.Clients) == 0 && (g.Guest || g.Protocol != "webdav") {
		return errors.New("请指定 1 至 32 个内网客户端地址")
	}
	for i, c := range g.Clients {
		if !PrivateIPv4(c) || c == g.Host || slices.Contains(g.Clients[:i], c) {
			return errors.New("客户端必须为不同的内网 IPv4 地址，不可为服务器自身")
		}
	}
	var valid bool
	switch {
	case g.Guest:
		valid = g.Digest == ""
	case g.Protocol == "smb":
		valid = secure.Hex(g.Digest, 16)
	case g.Protocol == "ftp":
		valid = ValidFTPVerifier(g.Digest)
	default:
		valid = secure.Hex(g.Digest, 32)
	}
	if !valid {
		return errors.New("共享凭据格式错误")
	}
	return nil
}

func ValidateShares(list []Share) error {
	if len(list) > 48 {
		return errors.New("最多保存 48 项共享")
	}
	counts := map[string]int{}
	for i, g := range list {
		if e := g.Check(); e != nil {
			return e
		}
		counts[g.Protocol]++
		if counts[g.Protocol] > 16 {
			return errors.New("单个协议最多保存 16 项共享")
		}
		for _, o := range list[:i] {
			if o.ID == g.ID || o.Protocol == g.Protocol && o.Name == g.Name {
				return errors.New("共享名称已使用")
			}
			if !g.Enabled || !o.Enabled || g.Protocol != o.Protocol {
				continue
			}
			if g.Host != o.Host {
				return errors.New("同一协议启用的共享必须使用同一监听地址")
			}
			if g.Protocol == "nfs" && (Under(g.Root, o.Root) || Under(o.Root, g.Root)) {
				return errors.New("不允许重叠的 NFS 导出目录")
			}
		}
	}
	return nil
}

func (s *State) Shared(id string) (Share, bool) {
	for _, g := range s.Shares {
		if g.ID == id {
			return g, true
		}
	}
	return Share{}, false
}
func (s *State) ShareUnder(root string) bool {
	return slices.ContainsFunc(s.Shares, func(g Share) bool { return Under(root, g.Root) })
}

func (s *State) exportRights(id, p string) Access {
	g, ok := s.Shared(id)
	if !ok || g.Protocol != "webdav" || !g.Active(time.Now()) || !Under(g.Root, p) {
		return 0
	}
	var mask Access
	switch g.Mode {
	case "read":
		mask = Browse | Read
	case "submit":
		mask = Browse | Create
	case "write":
		mask = All
	default:
		return 0
	}
	if p == g.Root {
		return mask &^ (Delete | Write)
	}
	return mask
}
