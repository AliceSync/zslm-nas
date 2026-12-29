package market

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/model"
)

// A personal record belongs to a stable web account and app ID, independently
// of the current grants, installed version, or presence of the publisher.
// Entries are addressed only by a hash. The request never supplies a pathname.
type Personal struct {
	ID       string    `json:"id"`
	Bytes    int64     `json:"bytes"`
	Modified time.Time `json:"modified"`
	Revision string    `json:"revision"`
}

func stateID(id, user string) string {
	return gnapp.Hash([]byte(id + "\x00" + user))
}

func (m *Manager) personalRecord(id, user string, loc Location) (Personal, error) {
	key := stateID(id, user)
	dir, e := m.dirFor(id, loc, false, false)
	if e != nil {
		return Personal{}, e
	}
	defer dir.Close()
	st, e := dir.stat(key)
	if e != nil {
		return Personal{}, e
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || sys.Nlink != 1 || st.Size() > gnapp.MaxState {
		return Personal{}, errPolicy
	}
	rev := gnapp.Hash([]byte(fmt.Sprintf("%s:%d:%d:%d:%d", key, sys.Ino, st.Size(), sys.Ctim.Sec, sys.Ctim.Nsec)))
	return Personal{ID: id, Bytes: st.Size(), Modified: st.ModTime().UTC(), Revision: rev}, nil
}

// personal is called with the exclusive manager lock. No worker can save
// data between validating a revision and removing the selected state.
func (m *Manager) personal(ctx context.Context, s registry, r Request) (Reply, error) {
	if !model.Name(r.User) {
		return Reply{}, os.ErrPermission
	}
	var ids []string
	for id := range s.History {
		if !gnapp.ID.MatchString(id) {
			return Reply{}, errPolicy
		}
		ids = append(ids, id)
	}
	for _, p := range m.builtin {
		ids = append(ids, p.ID)
	}
	if r.Action == "personal" {
		slices.Sort(ids)
		var out Reply
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return Reply{}, err
			}
			v, e := m.personalRecord(id, r.User, s.Locations[id])
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				return Reply{}, e
			}
			if v.Bytes != 0 {
				out.Personal = append(out.Personal, v)
			}
		}
		return out, nil
	}
	if !slices.Contains(ids, r.ID) || !hashOK(r.Digest) {
		return Reply{}, os.ErrPermission
	}
	v, e := m.personalRecord(r.ID, r.User, s.Locations[r.ID])
	if e != nil || v.Revision != r.Digest || v.Bytes == 0 {
		return Reply{}, errDigest
	}
	key := stateID(r.ID, r.User)
	dir, e := m.dirFor(r.ID, s.Locations[r.ID], false, false)
	if e != nil {
		return Reply{}, e
	}
	defer dir.Close()
	file := dir.path(key)
	switch r.Action {
	case "exportData":
		b, e := dir.load(key)
		if e != nil || int64(len(b)) != v.Bytes {
			return Reply{}, errDigest
		}
		return Reply{Data: b}, nil
	case "clearData":
		if r.Confirm != "ERASE "+r.ID {
			return Reply{}, os.ErrPermission
		}
		if e = m.stopOwner(ctx, r.ID, key); e != nil {
			return Reply{}, e
		}
		if e = os.Remove(file); e != nil {
			return Reply{}, e
		}
		return Reply{}, dir.Sync()
	}
	return Reply{}, os.ErrPermission
}
