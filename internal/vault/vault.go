package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

var (
	ErrUnsafe  = errors.New("拒绝访问链接或特殊文件")
	ErrPath    = errors.New("无效的文件或卷路径")
	ErrLimit   = errors.New("超出数量、大小或深度限制")
	ErrSpace   = errors.New("可用空间不足，已保留安全余量")
	ErrPolicy  = errors.New("此路径或子目录仍有关联的权限规则、应用或共享授权，请先解除关联")
	ErrChanged = errors.New("目标已改变，请刷新后重试")
	ErrHash    = errors.New("SHA-256 校验失败，未发布文件")
)

const (
	MaxFile    int64 = 256 << 30
	MinReserve int64 = 512 << 20
	maxEntries       = 20000
)

type FS struct {
	quotas             map[string]*quotaAccount
	measuring          map[string]*quotaScan
	scans              chan struct{}
	dirVersions        map[string]uint64
	dirEpoch, dirFloor uint64
	changes            atomic.Uint32
	base               string
	store              *model.Store
	mu                 sync.RWMutex
	slots              chan struct{}
	stageMu            sync.Mutex
	prepared           map[string]os.FileInfo
	watches            map[*TreeWatch]struct{}
	purging            map[string]bool
	checkVolume        func(string, *os.File) error
	volumeIdentity     func(string, *os.File) (string, error)
}

// ChangeID is a volatile content-directory cache invalidation counter.
func (fs *FS) ChangeID() uint32 { return fs.changes.Load() }

func New(base string, s *model.Store) *FS {
	return &FS{scans: make(chan struct{}, 2), base: base, store: s, slots: make(chan struct{}, 8), prepared: map[string]os.FileInfo{}, watches: map[*TreeWatch]struct{}{}}
}

// NewManaged requires validation of each opened volume descriptor.
func NewManaged(base string, s *model.Store, verify func(string, *os.File) (string, error)) *FS {
	fs := New(base, s)
	fs.volumeIdentity = verify
	return fs
}

type Entry struct {
	Name     string       `json:"name"`
	Path     string       `json:"path"`
	Dir      bool         `json:"dir"`
	Size     int64        `json:"size"`
	Modified time.Time    `json:"modified"`
	ETag     string       `json:"etag"`
	Owner    string       `json:"owner,omitempty"`
	Rights   model.Access `json:"rights"`
	Total    int64        `json:"total,omitempty"`
	Free     int64        `json:"free,omitempty"`
}

func (fs *FS) info(who, p string, f *os.File, s *model.State) (Entry, error) {
	fi, err := f.Stat()
	if err != nil {
		return Entry{}, err
	}
	st := fi.Sys().(*syscall.Stat_t)
	tag := fmt.Sprintf("%x-%x-%x-%x", st.Dev, st.Ino, fi.Size(), fi.ModTime().UnixNano())
	if fi.IsDir() {
		tag += fmt.Sprintf("-%x", max(fs.dirFloor, fs.dirVersions[p]))
	}
	entry := Entry{Name: path.Base(p), Path: p, Dir: fi.IsDir(), Size: fi.Size(), Modified: fi.ModTime(), ETag: tag, Rights: s.Rights(who, p)}
	if fi.IsDir() && s.Users[who].Role == "admin" {
		entry.Owner = s.Folder(p).Owner
	}
	return entry, nil
}

func split(p string) (string, string) {
	vol, sub, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if sub == "" {
		sub = "."
	}
	return vol, sub
}

// OpenShareDir uses the same no-symlink, single-filesystem walk as the
// web service, with the root agent's independent volume marker check.
func OpenShareDir(base, p string, check func(string, *os.File) error) (*os.File, error) {
	if check == nil || path.Dir(p) == "/" {
		return nil, ErrPath
	}
	return (&FS{base: base, checkVolume: check}).open(p, true)
}

func (fs *FS) open(p string, dir bool) (*os.File, error) {
	return fs.openChecked(p, dir, nil)
}

// Only provisioning can inspect an unbound root. All file operations require
// the policy and the agent to identify the same registration, on every open.
func (fs *FS) openChecked(p string, dir bool, provisioning *string) (*os.File, error) {
	if !model.Clean(p) || p == "/" {
		return nil, ErrPath
	}
	vol, sub := split(p)
	// The top level is root-owned in production. It must never be user writable.
	base := filepath.Join(fs.base, vol)
	meta, e := os.Lstat(base)
	if e != nil {
		return nil, e
	}
	if !meta.IsDir() {
		return nil, ErrPath
	}
	fd, e := syscall.Open(filepath.Join(base, "data"), syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	root := os.NewFile(uintptr(fd), vol)
	defer root.Close()
	if fs.volumeIdentity != nil {
		id, err := fs.volumeIdentity(vol, root)
		if err != nil || !secure.Hex(id, 32) {
			return nil, errors.Join(os.ErrNotExist, err)
		}
		if provisioning != nil && dir && sub == "." {
			*provisioning = id
		} else if fs.store.Snapshot().PoolIDs[vol] != id {
			return nil, os.ErrNotExist
		}
	}
	if fs.checkVolume != nil {
		if e = fs.checkVolume(vol, root); e != nil {
			return nil, errors.Join(os.ErrNotExist, e)
		}
	}
	if dir {
		return directory(root, sub)
	}
	return openAt(root, sub, syscall.O_RDONLY, 0)
}

func (fs *FS) stat(who, p string, s *model.State) (Entry, error) {
	if !s.Can(who, p, model.Browse) {
		return Entry{}, os.ErrPermission
	}
	if p == "/" {
		return Entry{Path: "/", Name: "/", Dir: true, Rights: model.Browse}, nil
	}
	f, e := fs.open(p, false)
	if e != nil {
		return Entry{}, e
	}
	defer f.Close()
	i, e := fs.info(who, p, f, s)
	if e == nil && path.Dir(p) == "/" {
		i.Total, i.Free, e = available(f)
	}
	return i, e
}

func (fs *FS) Stat(who, p string) (Entry, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.stat(who, p, fs.store.Snapshot())
}

func (fs *FS) Read(who, p string) (*os.File, Entry, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	s := fs.store.Snapshot()
	if !s.Can(who, p, model.Read|model.Browse) {
		return nil, Entry{}, os.ErrPermission
	}
	f, e := fs.open(p, false)
	if e != nil {
		return nil, Entry{}, e
	}
	i, e := fs.info(who, p, f, s)
	if e == nil && i.Dir {
		e = ErrPath
	}
	if e != nil {
		f.Close()
		return nil, Entry{}, e
	}
	return f, i, nil
}

// Policy updates serialize with path mutations so a grant can't be moved
// between its validation and publication.
func (fs *FS) Policy(paths []string, dirs bool, update func(*model.State) error) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, p := range paths {
		if p == "/" && !dirs {
			continue
		}
		f, e := fs.open(p, dirs)
		if e != nil {
			return e
		}
		f.Close()
	}
	return fs.homePolicy(update)
}

// DirectoryPolicy verifies the object and policy revision inside the same
// namespace lock as moves and deletes. A stale editor cannot grant rights
// to a different directory created under a name that was just reused.
func (fs *FS) DirectoryPolicy(who, p, etag string, revision uint64, update func(*model.State) error) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	s := fs.store.Snapshot()
	if u, ok := s.Users[who]; !ok || u.Disabled || u.Role != "admin" || p == "/" || !model.Clean(p) {
		return os.ErrPermission
	}
	v, err := fs.stat(who, p, s)
	if err != nil {
		return err
	}
	if !v.Dir || etag == "" || v.ETag != etag {
		return ErrChanged
	}
	return fs.store.Update(func(d *model.State) error {
		if d.Revision != revision {
			return ErrChanged
		}
		return update(d)
	})
}

func validTarget(p string) bool { return model.Clean(p) && path.Dir(p) != "/" }

func canCreate(s *model.State, who, p string) bool {
	return validTarget(p) && !s.ManagedPath(p) && s.Can(who, path.Dir(p), model.Browse|model.Create) && s.Can(who, p, model.Create)
}

func (fs *FS) Mkdir(who, p string) error { return fs.MkdirAuthorized(who, p, nil) }

// MkdirAuthorized revalidates a scoped device credential under the same
// mutation lock used to register and revoke folder grants.
func (fs *FS) MkdirAuthorized(who, p string, authorize func() bool) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if !canCreate(fs.store.Snapshot(), who, p) || authorize != nil && !authorize() {
		return os.ErrPermission
	}
	d, err := fs.open(path.Dir(p), true)
	if err != nil {
		return err
	}
	defer d.Close()
	fs.invalidate(p)
	return makeDir(d, path.Base(p))
}

type WriteOptions struct {
	budget *charge
	Limit  int64
	// ETag is required for replacement. Empty means create only.
	ETag     string
	SHA256   string
	Progress func(int64)
	// Authorize is called again just before publication. It must not call FS.
	Authorize func() bool
}

func (fs *FS) target(who, p, tag string) (*os.File, error) {
	s := fs.store.Snapshot()
	if !validTarget(p) {
		return nil, ErrPath
	}
	if tag != "" {
		if !s.Can(who, p, model.Write|model.Browse) {
			return nil, os.ErrPermission
		}
		i, e := fs.stat(who, p, s)
		if e != nil {
			return nil, e
		}
		if i.ETag != tag || i.Dir {
			return nil, ErrChanged
		}
	} else if !canCreate(s, who, p) {
		return nil, os.ErrPermission
	}
	d, e := fs.open(path.Dir(p), true)
	if e != nil {
		return nil, e
	}
	if tag == "" {
		f, e := openAt(d, path.Base(p), syscall.O_RDONLY, 0)
		if e == nil {
			d.Close()
			f.Close()
			return nil, os.ErrExist
		}
		if !errors.Is(e, os.ErrNotExist) {
			d.Close()
			return nil, e
		}
	}
	return d, nil
}

func stream(ctx context.Context, f *os.File, r io.Reader, w WriteOptions) (int64, error) {
	if w.Limit <= 0 || w.Limit > MaxFile {
		w.Limit = MaxFile
	}
	var h hash.Hash
	if w.SHA256 != "" {
		h = sha256.New()
	}
	buf := make([]byte, 256<<10)
	var n, check int64
	for {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		l, err := r.Read(buf)
		if l > 0 {
			if n+int64(l) > w.Limit {
				return n, ErrLimit
			}
			if n >= check {
				if w.Authorize != nil && !w.Authorize() {
					return n, os.ErrPermission
				}
				_, free, e := available(f)
				if e != nil {
					return n, e
				}
				if free < MinReserve+4<<20 {
					return n, ErrSpace
				}
				check = n + (4 << 20)
			}
			if err := w.budget.add(int64(l)); err != nil {
				return n, err
			}
			if _, e := f.Write(buf[:l]); e != nil {
				return n, e
			}
			if h != nil {
				h.Write(buf[:l])
			}
			n += int64(l)
			if w.Progress != nil {
				w.Progress(n)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
	}
	if h != nil && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), w.SHA256) {
		return n, ErrHash
	}
	return n, f.Sync()
}

func (fs *FS) Put(ctx context.Context, who, p string, r io.Reader, w WriteOptions) (int64, error) {
	select {
	case fs.slots <- struct{}{}:
		defer func() { <-fs.slots }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	fs.mu.RLock()
	d, err := fs.target(who, p, w.ETag)
	if err == nil && w.Authorize != nil && !w.Authorize() {
		d.Close()
		err = os.ErrPermission
	}
	fs.mu.RUnlock()
	if err != nil {
		return 0, err
	}
	defer d.Close()
	w.budget, err = fs.capacity(ctx, p, false)
	if err != nil {
		return 0, err
	}
	defer w.budget.cancel()
	if w.ETag != "" && w.budget.account != nil {
		prior, e := fs.Stat(who, p)
		if e != nil || prior.ETag != w.ETag {
			return 0, ErrChanged
		}
		w.budget.credit = prior.Size
	}
	stage, err := fs.staging(p)
	if err != nil {
		return 0, err
	}
	defer stage.Close()
	tmp := "pending-" + secure.Random(16)
	f, err := openAt(stage, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	defer remove(stage, tmp, false)
	n, err := stream(ctx, f, r, w)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return n, err
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cur, err := fs.target(who, p, w.ETag)
	if err != nil {
		return n, err
	}
	defer cur.Close()
	a, e1 := d.Stat()
	b, e2 := cur.Stat()
	if e1 != nil || e2 != nil || !os.SameFile(a, b) {
		return n, ErrChanged
	}
	if err = ctx.Err(); err != nil {
		return n, err
	}
	if w.Authorize != nil && !w.Authorize() {
		return n, os.ErrPermission
	}
	if err = fs.checkCharge(p, w.budget); err != nil {
		return n, err
	}
	fs.invalidate(p)
	return n, fs.published(w.budget, rename(stage, tmp, cur, path.Base(p), w.ETag != ""))
}

func (fs *FS) Move(who, p, to string) error {
	return fs.MoveIf(who, p, to, "")
}

// MoveIf compares the version under the same lock as the rename. An
// unversioned client can pass an empty tag to operate on the current item.
func (fs *FS) MoveIf(who, p, to, tag string) error {
	s := fs.store.Snapshot()
	source, _ := s.Capacity(p)
	dest, limit := s.Capacity(to)
	var budget *charge
	var watch *TreeWatch
	if source != dest && limit > 0 {
		if !validTarget(p) || !s.Can(who, p, model.Delete|model.Browse|model.Read) || !canCreate(s, who, to) || s.Pinned(p) || s.Pinned(to) {
			return os.ErrPermission
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		watch = fs.Watch(p)
		defer watch.Close()
		f, e := fs.open(p, false)
		if e != nil {
			return e
		}
		size, e := treeBytes(ctx, f, 0)
		f.Close()
		if e != nil {
			return e
		}
		budget, e = fs.capacity(ctx, to, false)
		if e != nil {
			return e
		}
		defer budget.cancel()
		if e = budget.add(size); e != nil {
			return e
		}
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if s != fs.store.Snapshot() || watch != nil && watch.Changed() {
		return ErrChanged
	}
	if !validTarget(p) || !s.Can(who, p, model.Delete|model.Browse|model.Read) || !canCreate(s, who, to) {
		return os.ErrPermission
	}
	if s.Pinned(p) || s.Pinned(to) {
		return ErrPolicy
	}
	if model.Under(p, to) {
		return ErrPath
	}
	a, _ := split(p)
	b, _ := split(to)
	if a != b {
		return errors.New("跨卷请先复制，核对后再删除源文件")
	}
	current, e := fs.stat(who, p, s)
	if e != nil {
		return e
	}
	if tag != "" && current.ETag != tag {
		return ErrChanged
	}
	src, e := fs.open(path.Dir(p), true)
	if e != nil {
		return e
	}
	defer src.Close()
	dst, e := fs.open(path.Dir(to), true)
	if e != nil {
		return e
	}
	defer dst.Close()
	if budget != nil {
		if e = fs.checkCharge(to, budget); e != nil {
			return e
		}
	}
	fs.invalidate(p)
	fs.invalidate(to)
	if source != dest {
		delete(fs.quotas, source)
	}
	e = rename(src, path.Base(p), dst, path.Base(to), false)
	if budget != nil {
		return fs.published(budget, e)
	}
	return e
}
