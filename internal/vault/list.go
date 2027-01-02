package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Pages follow the filesystem's native order. The cursor is made from a
// visible name and the directory ETag, never a raw kernel offset. It grants
// no authority. An outdated or inaccessible cursor forces a refresh.
type Page struct {
	Current Entry   `json:"current"`
	Items   []Entry `json:"items"`
	Next    string  `json:"next,omitempty"`
}

func sorted(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		return entries[i].Name < entries[j].Name
	})
}

func (fs *FS) List(who, p string) ([]Entry, error) {
	out := make([]Entry, 0)
	e := fs.Each(context.Background(), who, p, func(item Entry) error {
		if len(out) >= maxEntries {
			return ErrLimit
		}
		out = append(out, item)
		return nil
	})
	if e != nil {
		return nil, e
	}
	sorted(out)
	return out, nil
}

func (fs *FS) Page(ctx context.Context, who, p, cursor string, limit int) (Page, error) {
	return fs.PickPage(ctx, who, p, cursor, limit, "", "")
}

// PickPage scans only entries visible to who. A sparse filter may return an
// empty batch and a continuation. An anchor is scoped to the chosen filter.
func (fs *FS) PickPage(ctx context.Context, who, p, cursor string, limit int, kind, query string) (Page, error) {
	if kind != "" && kind != "dir" && kind != "iso" && kind != "any" || len(query) > 255 || strings.ContainsAny(query, "/\x00") {
		return Page{}, ErrPath
	}
	word := strings.ToLower(strings.TrimSpace(query))
	if limit < 1 || limit > 1000 {
		return Page{}, ErrLimit
	}
	start, err := fs.Stat(who, p)
	if err != nil {
		return Page{}, err
	}
	if !start.Dir {
		return Page{}, ErrPath
	}
	tagKey := start.ETag
	if word != "" || kind != "" {
		tagKey = secure.Digest(tagKey + "\x00" + kind + "\x00" + word)
	}
	var anchor string
	if cursor != "" {
		if len(cursor) > 512 {
			return Page{}, ErrPath
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if err != nil {
			return Page{}, ErrPath
		}
		tag, name, ok := strings.Cut(string(raw), "\x00")
		if !ok || name == "" || strings.ContainsAny(name, "/\x00") {
			return Page{}, ErrPath
		}
		if tag != tagKey {
			return Page{}, ErrChanged
		}
		anchor = name
	}
	page := Page{Current: start, Items: make([]Entry, 0, limit)}
	filled := errors.New("page full")
	scanned, last := 0, ""
	err = fs.scan(ctx, who, start, anchor, func(item Entry) error {
		match := (item.Dir || kind == "" || kind == "any" || kind == "iso" && strings.HasSuffix(strings.ToLower(item.Name), ".iso")) && (word == "" || strings.Contains(strings.ToLower(item.Name), word))
		if scanned >= 4096 || match && len(page.Items) >= limit {
			page.Next = base64.RawURLEncoding.EncodeToString([]byte(tagKey + "\x00" + last))
			return filled
		}
		scanned++
		last = item.Name
		if match {
			page.Items = append(page.Items, item)
		}
		return nil
	})
	if err != nil && err != filled {
		return Page{}, err
	}
	sorted(page.Items)
	return page, nil
}

// Each streams visible entries in bounded batches. Callbacks can write to
// the network without holding the vault lock and blocking other clients.
func (fs *FS) Each(ctx context.Context, who, p string, emit func(Entry) error) error {
	start, e := fs.Stat(who, p)
	if e != nil {
		return e
	}
	if !start.Dir {
		return ErrPath
	}
	return fs.scan(ctx, who, start, "", emit)
}

func (fs *FS) scan(ctx context.Context, who string, start Entry, after string, emit func(Entry) error) error {
	p := start.Path
	s := fs.store.Snapshot()
	if !s.Can(who, p, model.Browse) {
		return os.ErrPermission
	}
	var d *os.File
	var err error
	if p == "/" {
		d, err = os.Open(fs.base)
	} else {
		d, err = fs.open(p, true)
	}
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		batch, done, err := fs.readBatch(ctx, s, d, who, start, &after)
		if err != nil {
			return err
		}
		for _, v := range batch {
			if err = ctx.Err(); err != nil {
				return err
			}
			if fs.store.Snapshot() != s {
				return ErrChanged
			}
			if err = emit(v); err != nil {
				return err
			}
		}
		if done {
			if after != "" {
				return ErrChanged
			}
			return nil
		}
	}
}

func (fs *FS) readBatch(ctx context.Context, s *model.State, d *os.File, who string, start Entry, after *string) ([]Entry, bool, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if fs.store.Snapshot() != s {
		return nil, false, ErrChanged
	}
	p := start.Path
	if p != "/" {
		// A directory may have been renamed or replaced while the previous batch
		// was sent. Verify both the original descriptor and its current path.
		seen, e := fs.info(who, p, d, s)
		if e != nil {
			return nil, false, e
		}
		now, e := fs.stat(who, p, s)
		if e != nil {
			return nil, false, e
		}
		if seen.ETag != start.ETag || now.ETag != start.ETag {
			return nil, false, ErrChanged
		}
	}
	names, e := d.Readdirnames(256)
	if e != nil && e != io.EOF {
		return nil, false, e
	}
	if len(names) == 0 {
		return nil, true, nil
	}
	out := make([]Entry, 0, len(names))
	for _, name := range names {
		if *after != "" && name != *after {
			continue
		}
		sub := path.Join(p, name)
		if !model.Clean(sub) || !s.Can(who, sub, model.Browse) {
			continue
		}
		var item Entry
		if p == "/" {
			v, e := fs.stat(who, sub, s)
			// The virtual root deliberately omits offline and unpublished volumes.
			if e != nil {
				continue
			}
			item = v
		} else {
			f, e := openAt(d, name, syscall.O_RDONLY, 0)
			if e != nil {
				if errors.Is(e, ErrUnsafe) || errors.Is(e, syscall.ELOOP) || errors.Is(e, syscall.EXDEV) || errors.Is(e, syscall.ENXIO) || errors.Is(e, syscall.ENODEV) {
					continue
				}
				return nil, false, e
			}
			item, e = fs.info(who, sub, f, s)
			f.Close()
			if e != nil {
				return nil, false, e
			}
		}
		if *after != "" {
			*after = ""
			continue
		}
		out = append(out, item)
	}
	return out, false, nil
}
