package main

import (
	"github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/internal/plugin"
	"github.com/AliceSync/zslm-nas/internal/sftp"
	"github.com/AliceSync/zslm-nas/internal/transfer"
	"github.com/AliceSync/zslm-nas/internal/web"
)

// A missing optional identity disables the corresponding interface. On an
// ambiguous UID, disable every interface that would authorize that UID.
func peers(cfg *web.Config, webID int, lookup func(string) (int, int, error)) {
	const relay = "zslm-nas-link"
	names := []string{relay, "zslm-nas-net", transfer.Account, sftp.Login, sftp.KeyAccount}
	for _, id := range plugin.IDs {
		names = append(names, "gn-"+id)
	}
	ids := map[string]int{}
	count := map[int]int{webID: 1}
	for _, name := range names {
		if uid, _, err := lookup(name); err == nil && uid > 0 {
			ids[name] = uid
			count[uid]++
		}
	}
	for name, uid := range ids {
		if count[uid] != 1 {
			delete(ids, name)
		}
	}
	cfg.FetchUID = ids[transfer.Account]
	if uid := ids[relay]; uid > 0 {
		cfg.Link = &link.Socket{Path: link.ControlPath, UID: uid}
		cfg.Ingress = link.IngressPath
	} else {
		cfg.LinkUnavailable = true
	}
	for _, id := range plugin.IDs {
		if uid := ids["gn-"+id]; uid > 0 {
			cfg.Workers[id] = uid
		} else {
			cfg.WorkersUnavailable = true
		}
	}
	if cfg.Managed && ids[sftp.Login] > 0 && ids[sftp.KeyAccount] > 0 {
		cfg.SFTP = &web.SFTPSocket{Path: sftp.Socket, UserUID: ids[sftp.Login], KeyUID: ids[sftp.KeyAccount]}
	}
}
