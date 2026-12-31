package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const binName = ".zslmnas-trash"

type Trashed struct {
	ID   string    `json:"id"`
	User string    `json:"user"`
	Path string    `json:"path"`
	Size int64     `json:"size"`
	Dir  bool      `json:"dir"`
	Time time.Time `json:"time"`
}

func (fs *FS) trashDir(vol string, create bool) (*os.File, error) {
	if !model.Name(vol) {
		return nil, ErrPath
	}
	f, e := fs.open("/"+vol, true)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if create {
		if e = makeDir(f, binName); e != nil && !errors.Is(e, os.ErrExist) {
			return nil, e
		}
	}
	return directory(f, binName)
}

// Trash uses one same-filesystem rename. No user-controlled path is ever
// used as the directory name of a trash entry.
func (fs *FS) Trash(who, p string) (Trashed, error) {
	return fs.TrashIf(who, p, "")
}

func (fs *FS) TrashIf(who, p, tag string) (Trashed, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	var out Trashed
	s := fs.store.Snapshot()
	if !validTarget(p) || !s.Can(who, p, model.Browse|model.Delete) {
		return out, os.ErrPermission
	}
	if s.Pinned(p) {
		return out, ErrPolicy
	}
	fi, e := fs.stat(who, p, s)
	if e != nil {
		return out, e
	}
	if tag != "" && fi.ETag != tag {
		return out, ErrChanged
	}
	vol, _ := split(p)
	d, e := fs.open(path.Dir(p), true)
	if e != nil {
		return out, e
	}
	defer d.Close()
	b, e := fs.trashDir(vol, true)
	if e != nil {
		return out, e
	}
	defer b.Close()
	id := secure.Random(16)
	if e = makeDir(b, id); e != nil {
		return out, e
	}
	t, e := directory(b, id)
	if e != nil {
		return out, e
	}
	defer t.Close()
	out = Trashed{vol + ":" + id, strings.TrimPrefix(who, "personal:"), p, fi.Size, fi.Dir, time.Now().UTC()}
	m, e := openAt(t, "info.json", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return out, e
	}
	e = json.NewEncoder(m).Encode(out)
	if e == nil {
		e = m.Sync()
	}
	if ce := m.Close(); e == nil {
		e = ce
	}
	if e == nil {
		e = t.Sync()
	}
	if e != nil {
		return out, e
	}
	if e = b.Sync(); e != nil {
		return out, e
	}
	fs.invalidate(p)
	e = rename(d, path.Base(p), t, "data", false)
	return out, e
}

var trashID = regexp.MustCompile("^[0-9a-f]{32}$")

func (fs *FS) lookup(who, vol, id string, bin *os.File) (Trashed, error) {
	var t Trashed
	if !trashID.MatchString(id) {
		return t, ErrPath
	}
	if fs.purging[vol+":"+id] {
		return t, ErrPurgeBusy
	}
	d, e := directory(bin, id)
	if e != nil {
		return t, e
	}
	defer d.Close()
	m, e := openAt(d, "info.json", syscall.O_RDONLY, 0)
	if e != nil {
		return t, e
	}
	defer m.Close()
	if e = secure.Decode(io.LimitReader(m, 16384), &t); e != nil {
		return t, e
	}
	v, _ := split(t.Path)
	if !validTarget(t.Path) || v != vol || t.ID != vol+":"+id {
		return t, ErrPath
	}
	s := fs.store.Snapshot()
	user, personal := strings.CutPrefix(who, "personal:")
	global := !personal && s.Users[user].Role == "admin"
	if !s.Can(who, t.Path, model.Browse|model.Delete) || (!global && t.User != user) {
		return t, os.ErrPermission
	}
	f, e := openAt(d, "data", syscall.O_RDONLY, 0)
	if e != nil {
		return t, e
	}
	f.Close()
	return t, nil
}

type TrashPage struct {
	Items []Trashed `json:"items"`
	Next  string    `json:"next,omitempty"`
}

func (fs *FS) Bin(who string) ([]Trashed, error) {
	page, err := fs.bin(context.Background(), who, "", maxEntries)
	if err == nil && page.Next != "" {
		return nil, ErrLimit
	}
	return page.Items, err
}

// BinPage follows directory order within each volume. The anchor must still
// be a visible entry. A cursor never bypasses lookup, including after revoke.
func (fs *FS) BinPage(ctx context.Context, who, cursor string, limit int) (TrashPage, error) {
	if limit < 1 || limit > 1000 {
		return TrashPage{}, ErrLimit
	}
	return fs.bin(ctx, who, cursor, limit)
}
func (fs *FS) bin(ctx context.Context, who, cursor string, limit int) (TrashPage, error) {
	vols, e := os.ReadDir(fs.base)
	if e != nil {
		return TrashPage{}, e
	}
	s := fs.store.Snapshot()
	vol, after, _ := strings.Cut(cursor, ":")
	if cursor != "" && (!model.Name(vol) || !trashID.MatchString(after)) {
		return TrashPage{}, ErrPath
	}
	page := TrashPage{Items: make([]Trashed, 0, min(limit, 600))}
	for _, v := range vols {
		if e = ctx.Err(); e != nil {
			return TrashPage{}, e
		}
		if (after != "" && vol != v.Name()) || !model.Name(v.Name()) || !s.Can(who, "/"+v.Name(), model.Browse) {
			continue
		}
		b, err := fs.trashDir(v.Name(), false)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return TrashPage{}, err
		}
		for {
			var done bool
			done, err = fs.binBatch(ctx, b, s, who, v.Name(), &after, &page, limit)
			if err != nil || done {
				break
			}
		}
		b.Close()
		if err != nil {
			return TrashPage{}, err
		}
		if page.Next != "" {
			break
		}
	}
	if after != "" || fs.store.Snapshot() != s {
		return TrashPage{}, ErrChanged
	}
	sort.Slice(page.Items, func(i, j int) bool { return page.Items[i].Time.After(page.Items[j].Time) })
	return page, nil
}

func (fs *FS) binBatch(ctx context.Context, b *os.File, s *model.State, who, vol string, after *string, page *TrashPage, limit int) (bool, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if fs.store.Snapshot() != s {
		return false, ErrChanged
	}
	now, err := fs.trashDir(vol, false)
	if err != nil {
		return false, err
	}
	orig, e1 := b.Stat()
	current, e2 := now.Stat()
	now.Close()
	if e1 != nil || e2 != nil || !os.SameFile(orig, current) {
		return false, ErrChanged
	}
	ids, err := b.Readdirnames(128)
	if err != nil && err != io.EOF {
		return false, err
	}
	for _, id := range ids {
		if err = ctx.Err(); err != nil {
			return false, err
		}
		if *after != "" && *after != id {
			continue
		}
		t, err := fs.lookup(who, vol, id, b)
		if err != nil {
			continue
		}
		if *after != "" {
			*after = ""
			continue
		}
		if len(page.Items) >= limit {
			page.Next = page.Items[len(page.Items)-1].ID
			return true, nil
		}
		page.Items = append(page.Items, t)
	}
	return len(ids) == 0, nil
}

func (fs *FS) Restore(who, token string, permanent bool) error {
	_, err := fs.RestorePath(who, token, permanent)
	return err
}

// Report the authorized original path for the file activity feed. Never
// disclose the internal trash token or accept a path supplied by a client.
func (fs *FS) RestorePath(who, token string, permanent bool) (string, error) {
	var name string
	err := fs.restore(who, token, permanent, &name)
	return name, err
}
func (fs *FS) restore(who, token string, permanent bool, original *string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	vol, id, _ := strings.Cut(token, ":")
	b, e := fs.trashDir(vol, false)
	if e != nil {
		return e
	}
	defer b.Close()
	t, e := fs.lookup(who, vol, id, b)
	if e != nil {
		return e
	}
	*original = t.Path
	from, e := directory(b, id)
	if e != nil {
		return e
	}
	defer from.Close()
	if !permanent {
		s := fs.store.Snapshot()
		if !canCreate(s, who, t.Path) {
			return os.ErrPermission
		}
		if s.Pinned(t.Path) {
			return ErrPolicy
		}
		d, e := fs.open(path.Dir(t.Path), true)
		if e != nil {
			return e
		}
		defer d.Close()
		fs.invalidate(t.Path)
		if e = rename(from, "data", d, path.Base(t.Path), false); e != nil {
			return e
		}
	} else {
		// Keep metadata until the payload is gone. If a recursive delete fails,
		// the remaining payload can still be located and deletion retried.
		home, _ := fs.store.Snapshot().Capacity(t.Path)
		delete(fs.quotas, home)
		fs.invalidate(t.Path)
		if e = fs.purgePayload(from, token); e != nil {
			return e
		}
		if e = from.Sync(); e != nil {
			return e
		}
	}
	if e = remove(from, "info.json", false); e != nil {
		return e
	}
	if e = remove(b, id, true); e != nil {
		return e
	}
	return b.Sync()
}

// purgePayload is entered and returned with the write lock held. A trash
// directory has only one generated name, and no public path can reach it.
// Reserve that entry exclusively while allowing unrelated I/O to proceed.
var ErrPurgeBusy = errors.New("回收站正在清理，请稍后重试")

func (fs *FS) purgePayload(from *os.File, token string) error {
	if len(fs.purging) >= 2 || fs.purging[token] {
		return ErrPurgeBusy
	}
	if fs.purging == nil {
		fs.purging = map[string]bool{}
	}
	fs.purging[token] = true
	fs.mu.Unlock()
	defer func() { fs.mu.Lock(); delete(fs.purging, token) }()
	return purge(from, "data", 0)
}
