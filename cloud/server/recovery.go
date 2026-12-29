package server

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

type backup struct {
	Format  int
	Zone    string
	Devices map[string]Device
	Retired []string
}

func suspended(d Device) Device {
	d.Epoch++
	d.Disabled = true
	d.Tokens = nil
	d.Current = ""
	d.Bound = ""
	return d
}

// Backup deliberately excludes private identities, session data and token
// verifiers. A backup cannot be used as a second active authorization store.
func (s *Store) Backup(w io.Writer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := backup{Format: 1, Zone: s.zone, Devices: map[string]Device{}, Retired: s.db.Retired}
	for id, d := range s.db.Devices {
		b.Devices[id] = suspended(d)
	}
	return json.NewEncoder(w).Encode(b)
}
func (s *Store) RestoreBackup(r io.Reader) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.db.Devices) != 0 || len(s.db.Retired) != 0 || s.db.Admin.Name != "" {
		return errors.New("请在全新服务端首次设置前恢复")
	}
	var b backup
	if err := secure.Decode(io.LimitReader(r, 16<<20), &b); err != nil || b.Format != 1 || b.Zone != s.zone || len(b.Devices) > 1024 {
		return errors.New("备份格式或设备域名不一致")
	}
	for id, d := range b.Devices {
		b.Devices[id] = suspended(d)
	}
	db := database{Devices: b.Devices, Retired: b.Retired}
	if !db.valid() {
		return errors.New("设备清单无效")
	}
	s.db = db
	return s.saveLocked(Event{Action: "restore", IP: "local"})
}

// Reset is available only to the owner of the locked, offline state directory.
func (s *Store) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.online {
		s.dropLocked(l)
	}
	for id, d := range s.db.Devices {
		s.db.Devices[id] = suspended(d)
	}
	s.db.Admin = account{}
	return s.saveLocked(Event{Action: "reset", IP: "local"})
}
