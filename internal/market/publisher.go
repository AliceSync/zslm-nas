package market

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
)

func (s registry) suspended(key string) bool {
	return key != "" && slices.Contains(s.Suspended, key)
}

// The writer lock drains any in-flight calls and prevents new ones from
// racing the registry mutation. Commit the block BEFORE trying to retire
// workers, even if a service is stuck or the client goes away. Restoring
// trust never re-enables an app. Retrying suspension also retries cleanup.
func (m *Manager) publisher(s registry, r Request) (Reply, error) {
	fp := gnapp.Fingerprint(r.Key)
	if fp == "" || !slices.Contains(s.Keys, r.Key) || r.Confirm != strings.ToUpper(r.Action)+" "+fp {
		return Reply{}, errors.New("请核对已登记的发行者并输入操作名和完整公钥指纹")
	}
	switch r.Action {
	case "suspend":
		if !s.suspended(r.Key) {
			s.Suspended = append(s.Suspended, r.Key)
		}
		for id, v := range s.Installed {
			if v.Key == r.Key {
				v.Enabled = false
				s.Installed[id] = v
			}
		}
		if e := m.save(s); e != nil {
			return Reply{}, e
		}
	case "restore":
		if !s.suspended(r.Key) {
			return Reply{}, errDigest
		}
	default:
		return Reply{}, errPolicy
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	failed := false
	for id, v := range s.Installed {
		if v.Key == r.Key && m.stop(ctx, id) != nil {
			failed = true
		}
	}
	if failed {
		return Reply{}, errors.New("发行者已隔离，部分实例未确认停止。请重试停止或在可信控制台检查应用服务")
	}
	if r.Action == "restore" {
		s.Suspended = slices.DeleteFunc(s.Suspended, func(k string) bool { return k == r.Key })
		if e := m.save(s); e != nil {
			return Reply{}, e
		}
	}
	return m.list(s), nil
}
