package model

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// SFTPDevice stores a public-key fingerprint, never a login secret. A key
// identifies one share across the whole appliance, even after disabling it.
type SFTPDevice DAVToken

func (d SFTPDevice) Active(now time.Time) bool { return DAVToken(d).Active(now) }
func validSFTP(devices []SFTPDevice) bool {
	if len(devices) > MaxDevices {
		return false
	}
	for i, t := range devices {
		if !DAVToken(t).validDevice() || t.Root == "/" || (t.Mode != "read" && t.Mode != "add") {
			return false
		}
		for _, old := range devices[:i] {
			if t.ID == old.ID || t.Hash == old.Hash || strings.EqualFold(t.Label, old.Label) {
				return false
			}
		}
	}
	return true
}
func (u *Account) IssueSFTP(label, root, mode, key string, days int, now time.Time) error {
	digest, e := secure.KeyDigest(key)
	if e != nil {
		return e
	}
	if u.Disabled || days < 1 || days > 365 {
		return errors.New("请检查账户状态，设备有效期须为 1 至 365 天")
	}
	list := slices.DeleteFunc(slices.Clone(u.SFTP), func(t SFTPDevice) bool { return !now.Before(t.Expires) })
	d := SFTPDevice{ID: secure.Random(12), Label: strings.TrimSpace(label), Root: root, Mode: mode, Created: now.UTC(), Expires: now.UTC().Add(time.Duration(days) * 24 * time.Hour), Hash: digest}
	list = append(list, d)
	if !validSFTP(list) {
		return errors.New("请检查设备名称、公钥、权限和共享目录，最多授权 8 台设备且不可重复")
	}
	u.SFTP = list
	return nil
}
func (s *State) SFTPByKey(hash string, now time.Time) (string, SFTPDevice, bool) {
	if s.SFTPEnabled {
		for name, u := range s.Users {
			if !u.Disabled {
				for _, d := range u.SFTP {
					if secure.Same(d.Hash, hash) && d.Active(now) && s.Can(name, d.Root, Browse) {
						return name, d, true
					}
				}
			}
		}
	}
	return "", SFTPDevice{}, false
}
