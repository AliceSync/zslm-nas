package model

// A WebDAV share is a network authorization. Only the key-based SFTP
// gateway still has an account-bound device list.
import (
	"github.com/AliceSync/zslm-nas/internal/secure"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxDevices = 8

type Device struct {
	ID      string    `json:"id"`
	Label   string    `json:"label"`
	Root    string    `json:"root"`
	Mode    string    `json:"mode"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Hash    string    `json:"hash"`
}

func (t Device) validDevice() bool {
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

func (t Device) Active(now time.Time) bool { return !now.Before(t.Created) && now.Before(t.Expires) }

func (s *State) deviceRootUnder(p string, now time.Time) bool {
	for _, u := range s.Users {
		if !u.Disabled {
			for _, t := range u.SFTP {
				if t.Active(now) && Under(p, t.Root) {
					return true
				}
			}
		}
	}
	return false
}
