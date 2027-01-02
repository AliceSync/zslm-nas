package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// SearchPage walks in filesystem order, descending into each visible directory
// before visiting its next sibling. The cursor identifies the first visible
// entry not yet returned. A resume reopens and reauthorizes its ancestors,
// without retaining descriptors or growing a queue between HTTP requests.
func (fs *FS) SearchPage(ctx context.Context, who string, roots []Entry, word, cursor string, limit int) (Page, error) {
	word = strings.ToLower(strings.TrimSpace(word))
	if word == "" || len(word) > 255 || !utf8.ValidString(word) || strings.ContainsAny(word, "/\x00") || len(cursor) > 3000 {
		return Page{}, ErrPath
	}
	if limit < 1 || limit > 500 {
		return Page{}, ErrLimit
	}
	policy := fs.store.Snapshot()
	page := Page{Items: []Entry{}}
	var key strings.Builder
	key.WriteString(who + "\x00" + word + "\x00" + strconv.FormatUint(policy.Revision, 10))
	for _, d := range roots {
		if !d.Dir || !model.Clean(d.Path) {
			return Page{}, ErrPath
		}
		key.WriteString("\x00" + d.Path + "\x00" + d.ETag)
	}
	if len(roots) == 1 {
		page.Current = roots[0]
	}
	prefix := secure.Digest(key.String())
	var resume, expected string
	if cursor != "" {
		b, e := base64.RawURLEncoding.Strict().DecodeString(cursor)
		if e != nil {
			return Page{}, ErrPath
		}
		h, p, ok := strings.Cut(string(b), "\x00")
		if !ok || !secure.Hex(h, 32) || !model.Clean(p) || p == "/" {
			return Page{}, ErrPath
		}
		expected, resume = h, p
	}
	full := errors.New("search page full")
	count := 0
	var walk func(Entry, string) error
	walk = func(dir Entry, parentTag string) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if fs.store.Snapshot() != policy {
			return ErrChanged
		}
		tag := secure.Digest(parentTag + "\x00" + dir.Path + "\x00" + dir.ETag)
		nextKey := func(v Entry) string { return secure.Digest(tag + "\x00" + v.Path + "\x00" + v.ETag) }
		visit := func(v Entry) error {
			if fs.store.Snapshot() != policy {
				return ErrChanged
			}
			if count == 4096 || len(page.Items) == limit {
				page.Next = base64.RawURLEncoding.EncodeToString([]byte(nextKey(v) + "\x00" + v.Path))
				return full
			}
			count++
			if strings.Contains(strings.ToLower(v.Name), word) {
				page.Items = append(page.Items, v)
			}
			if v.Dir {
				return walk(v, tag)
			}
			return nil
		}
		after := ""
		if resume != "" {
			rest := strings.TrimPrefix(resume, strings.TrimSuffix(dir.Path, "/")+"/")
			name, _, deeper := strings.Cut(rest, "/")
			v, e := fs.Stat(who, path.Join(dir.Path, name))
			if e != nil || deeper && !v.Dir {
				return ErrChanged
			}
			if deeper {
				if e = walk(v, tag); e != nil {
					return e
				}
			} else {
				if v.Path != resume || expected != nextKey(v) {
					return ErrChanged
				}
				resume = ""
				if e = visit(v); e != nil {
					return e
				}
			}
			after = name
		}
		return fs.scan(ctx, who, dir, after, visit)
	}
	for _, root := range roots {
		if resume != "" && (!model.Under(root.Path, resume) || root.Path == resume) {
			continue
		}
		e := walk(root, prefix)
		if e == full {
			break
		}
		if e != nil {
			return Page{}, e
		}
	}
	if resume != "" || fs.store.Snapshot() != policy {
		return Page{}, ErrChanged
	}
	return page, nil
}
