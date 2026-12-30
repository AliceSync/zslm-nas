package vault

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Re-evaluate access whenever an immutable policy snapshot changes, even
// during a single long file in a checksum or a streaming ZIP.
type accessReader struct {
	ctx         context.Context
	r           io.Reader
	store       *model.Store
	actor, path string
	policy      *model.State
}

func (r *accessReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	current := r.store.Snapshot()
	if current != r.policy {
		if !current.Can(r.actor, r.path, model.Browse|model.Read) {
			return 0, os.ErrPermission
		}
		r.policy = current
	}
	return r.r.Read(b)
}
func (fs *FS) authorized(ctx context.Context, r io.Reader, who, p string) io.Reader {
	return &accessReader{ctx: ctx, r: r, store: fs.store, actor: who, path: p}
}

func (fs *FS) Checksum(ctx context.Context, who, p string) (string, error) {
	return fs.ChecksumIf(ctx, who, p, "")
}

func (fs *FS) ChecksumIf(ctx context.Context, who, p, tag string) (string, error) {
	f, v, err := fs.Read(who, p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if tag != "" && v.ETag != tag {
		return "", ErrChanged
	}
	h := sha256.New()
	if _, err = io.Copy(h, fs.authorized(ctx, f, who, p)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Walk is intentionally bounded. Entries missing Browse are never exposed.
func (fs *FS) Walk(ctx context.Context, who, p string, limit int, visit func(Entry) error) error {
	if limit <= 0 || limit > 50000 {
		limit = 50000
	}
	dirs := []string{p}
	for len(dirs) > 0 {
		if e := ctx.Err(); e != nil {
			return e
		}
		d := dirs[0]
		dirs = dirs[1:]
		e := fs.Each(ctx, who, d, func(v Entry) error {
			if limit == 0 {
				return ErrLimit
			}
			limit--
			if e := visit(v); e != nil {
				return e
			}
			if v.Dir {
				dirs = append(dirs, v.Path)
			}
			return nil
		})
		if e != nil {
			return e
		}
	}
	return nil
}

func (fs *FS) Zip(ctx context.Context, who, p string, out io.Writer) error {
	st, e := fs.Stat(who, p)
	if e != nil {
		return e
	}
	if !st.Dir || p == "/" || st.Rights&model.Read == 0 {
		return os.ErrPermission
	}
	// Discover denied or over-limit entries before committing the HTTP headers.
	var items []Entry
	e = fs.Walk(ctx, who, p, 50000, func(v Entry) error {
		if v.Rights&model.Read == 0 {
			return os.ErrPermission
		}
		items = append(items, v)
		return nil
	})
	if e != nil {
		return e
	}
	if len(items) == 0 {
		items = append(items, st)
	}
	z := zip.NewWriter(out)
	add := func(v Entry) error {
		if !fs.store.Snapshot().Can(who, v.Path, model.Read|model.Browse) {
			return os.ErrPermission
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		name := strings.TrimPrefix(v.Path, path.Dir(p))
		name = strings.TrimPrefix(name, "/")
		if v.Dir {
			name += "/"
		}
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store, Modified: v.Modified})
		if err != nil {
			return err
		}
		if v.Dir {
			return nil
		}
		f, current, err := fs.Read(who, v.Path)
		if err != nil {
			return err
		}
		defer f.Close()
		if current.ETag != v.ETag {
			return ErrChanged
		}
		_, err = io.Copy(w, fs.authorized(ctx, f, who, v.Path))
		return err
	}
	for _, v := range items {
		if e = add(v); e != nil {
			return e
		}
	}
	return z.Close()
}

func (fs *FS) Copy(ctx context.Context, who, p, to string) error {
	return fs.CopyIf(ctx, who, p, to, "", nil)
}
func (fs *FS) CopyIf(ctx context.Context, who, p, to, tag string, authorize func() bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validTarget(to) || !validTarget(p) || model.Under(p, to) {
		return ErrPath
	}
	fs.mu.Lock()
	state := fs.store.Snapshot()
	src, e := fs.stat(who, p, state)
	if e == nil && tag != "" && src.ETag != tag {
		e = ErrChanged
	}
	var watch *TreeWatch
	if e == nil {
		watch = fs.watchLocked(p)
	}
	fs.mu.Unlock()
	if e != nil {
		return e
	}
	defer watch.Close()
	live := func() bool {
		return !watch.changed.Load() && state == fs.store.Snapshot() && (authorize == nil || authorize())
	}
	if !src.Dir {
		f, _, e := fs.Read(who, p)
		if e != nil {
			return e
		}
		defer f.Close()
		_, e = fs.Put(ctx, who, to, f, WriteOptions{Authorize: live})
		return e
	}
	select {
	case fs.slots <- struct{}{}:
		defer func() { <-fs.slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	// Use a single snapshot. Abort publication if ACLs, source or destination
	// change. Copy into a private hidden directory, then rename as one unit.
	fs.mu.RLock()
	parent, e := fs.target(who, to, "")
	fs.mu.RUnlock()
	if e != nil {
		return e
	}
	defer parent.Close()
	budget, e := fs.capacity(ctx, to, false)
	if e != nil {
		return e
	}
	defer budget.cancel()
	stage, e := fs.staging(to)
	if e != nil {
		return e
	}
	defer stage.Close()
	tmp := "copy-" + secure.Random(16)
	if e = makeDir(stage, tmp); e != nil {
		return e
	}
	defer purge(stage, tmp, 0)
	dst, e := directory(stage, tmp)
	if e != nil {
		return e
	}
	defer dst.Close()
	from, e := fs.open(p, true)
	if e != nil {
		return e
	}
	defer from.Close()
	remaining := 50000
	var walk func(*os.File, *os.File, string, string) error
	walk = func(old, newDir *os.File, source, target string) error {
		if !live() {
			return ErrChanged
		}
		if !state.Can(who, source, model.Browse|model.Read) || !canCreate(state, who, target) {
			return os.ErrPermission
		}
		names, err := old.Readdirnames(maxEntries + 1)
		if err != nil && err != io.EOF {
			return err
		}
		if len(names) > maxEntries {
			return ErrLimit
		}
		for _, name := range names {
			if e := ctx.Err(); e != nil {
				return e
			}
			if strings.HasPrefix(name, ".zslmnas-") {
				continue
			}
			remaining--
			if remaining < 0 {
				return ErrLimit
			}
			a, b := path.Join(source, name), path.Join(target, name)
			if !state.Can(who, a, model.Read|model.Browse) || !canCreate(state, who, b) {
				return os.ErrPermission
			}
			err = func() error {
				f, e := openAt(old, name, syscall.O_RDONLY, 0)
				if e != nil {
					return e
				}
				defer f.Close()
				fi, e := f.Stat()
				if e != nil {
					return e
				}
				if fi.IsDir() {
					if e = makeDir(newDir, name); e != nil {
						return e
					}
					child, e := directory(newDir, name)
					if e != nil {
						return e
					}
					defer child.Close()
					return walk(f, child, a, b)
				}
				g, e := openAt(newDir, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
				if e != nil {
					return e
				}
				_, e = stream(ctx, g, f, WriteOptions{Authorize: live, budget: budget})
				return errors.Join(e, g.Close())
			}()
			if err != nil {
				return err
			}
		}
		return newDir.Sync()
	}
	if e = walk(from, dst, p, to); e != nil {
		return e
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if !live() {
		return ErrChanged
	}
	current, err := fs.stat(who, p, state)
	if err != nil || current.ETag != src.ETag {
		return ErrChanged
	}
	d, e := fs.target(who, to, "")
	if e != nil {
		return e
	}
	defer d.Close()
	before, a := parent.Stat()
	after, b := d.Stat()
	if a != nil || b != nil || !os.SameFile(before, after) {
		return ErrChanged
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if e := fs.checkCharge(to, budget); e != nil {
		return e
	}
	fs.invalidate(to)
	return fs.published(budget, rename(stage, tmp, d, path.Base(to), false))
}
