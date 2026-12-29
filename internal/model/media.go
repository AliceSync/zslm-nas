package model

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// MediaGrant is an explicit, read-only export to selected LAN addresses.
// A promoted or disabled principal can never widen the export.
type MediaGrant struct {
	Host    string   `json:"host"`
	Clients []string `json:"clients"`
	User    string   `json:"user"`
	Root    string   `json:"root"`
	ID      string   `json:"id"`
}

func PrivateIPv4(addr string) bool {
	ip, e := netip.ParseAddr(addr)
	return e == nil && ip.Is4() && ip.IsPrivate() && ip.String() == addr
}
func (g MediaGrant) Valid() bool {
	if !PrivateIPv4(g.Host) || len(g.Clients) == 0 || len(g.Clients) > 32 || !Name(g.User) || !Clean(g.Root) || g.Root == "/" || !secure.Hex(g.ID, 16) {
		return false
	}
	for i, client := range g.Clients {
		if !PrivateIPv4(client) || client == g.Host || slices.Index(g.Clients, client) != i {
			return false
		}
	}
	return true
}
func (s *State) validateMedia() error {
	if s.Media == nil {
		return nil
	}
	if !s.Media.Valid() {
		return errors.New("媒体共享配置不完整，请选择内网地址、播放器、目录和成员")
	}
	if user, ok := s.Users[s.Media.User]; !ok || user.Role == "admin" || user.Disabled {
		return errors.New("媒体库必须使用可用的非管理员身份")
	}
	return nil
}
func (s *State) MediaCan(id, p string, read bool) bool {
	g := s.Media
	if g == nil || g.ID != id || !Under(g.Root, p) || s.Users[g.User].Role == "admin" {
		return false
	}
	mask := Browse
	if read {
		mask |= Read
	}
	return s.Can(g.User, p, mask)
}
