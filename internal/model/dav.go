package model

import (
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const MaxDevices = 8

// DAVToken is the private record for a single client. A device can only
// reduce the file privileges of its owner. Its password cannot log into NAS.
type DAVToken struct {
	ID      string    `json:"id"`
	Label   string    `json:"label"`
	Root    string    `json:"root"`
	Mode    string    `json:"mode"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Hash    string    `json:"hash"`
}

func (t DAVToken) valid() bool {
	return slices.Contains([]string{"read", "submit", "inherit"}, t.Mode) && t.validDevice()
}
func (t DAVToken) validDevice() bool {
	if !secure.Hex(t.ID, 12) || !secure.Hex(t.Hash, 32) || !Clean(t.Root) {
		return false
	}
	if t.Label == "" || !utf8.ValidString(t.Label) || utf8.RuneCountInString(t.Label) > 40 || strings.TrimSpace(t.Label) != t.Label {
		return false
	}
	for _, r := range t.Label {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return false
		}
	}
	d := t.Expires.Sub(t.Created)
	return !t.Created.IsZero() && d > 0 && d <= 365*24*time.Hour
}
func validDevices(tokens []DAVToken) bool {
	if len(tokens) > MaxDevices {
		return false
	}
	for i, t := range tokens {
		if !t.valid() {
			return false
		}
		for _, other := range tokens[:i] {
			if t.ID == other.ID || t.Hash == other.Hash || strings.EqualFold(t.Label, other.Label) {
				return false
			}
		}
	}
	return true
}
func (t DAVToken) Active(now time.Time) bool { return !now.Before(t.Created) && now.Before(t.Expires) }
func (u Account) HasDAV(now time.Time) bool {
	return !u.Disabled && slices.ContainsFunc(u.DAV, func(t DAVToken) bool { return t.Active(now) })
}

func (u Account) FindDAV(digest string, now time.Time) (DAVToken, bool) {
	if !u.Disabled {
		for _, t := range u.DAV {
			if secure.Same(t.Hash, digest) && t.Active(now) {
				return t, true
			}
		}
	}
	return DAVToken{}, false
}

func (u *Account) IssueDAV(label, root, mode string, days int, now time.Time) (string, error) {
	if days == 0 {
		days = 30
	}
	if days < 1 || days > 365 {
		return "", errors.New("设备有效期应在 1 至 365 天之间")
	}
	if mode == "" {
		mode = "read"
	}
	if label == "" {
		label = "WebDAV"
	}
	if root == "" {
		root = "/"
	}
	if u.Disabled {
		return "", errors.New("当前账户只能创建只读设备")
	}
	active := slices.DeleteFunc(u.DAV, func(t DAVToken) bool { return !now.Before(t.Expires) })
	if len(active) >= MaxDevices {
		return "", errors.New("最多授权 8 台设备，请先撤销不再使用的设备")
	}
	token := "gn_" + secure.Random(32)
	t := DAVToken{ID: secure.Random(12), Label: strings.TrimSpace(label), Root: root, Mode: mode, Created: now.UTC(), Expires: now.UTC().Add(time.Duration(days) * 24 * time.Hour), Hash: secure.Digest(token)}
	if !t.valid() {
		return "", errors.New("请检查设备名称、访问模式与目录")
	}
	for _, x := range active {
		if strings.EqualFold(x.Label, t.Label) {
			return "", errors.New("该设备名称已存在，请更换名称或先撤销原设备")
		}
	}
	u.DAV = append(active, t)
	return token, nil
}

func (s *State) deviceRootUnder(p string, now time.Time) bool {
	for _, u := range s.Users {
		if !u.Disabled {
			for _, t := range u.SFTP {
				if t.Active(now) && Under(p, t.Root) {
					return true
				}
			}
			for _, t := range u.DAV {
				if t.Active(now) && Under(p, t.Root) {
					return true
				}
			}
		}
	}
	return false
}
