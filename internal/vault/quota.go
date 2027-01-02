package vault

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

var ErrQuota = errors.New("个人目录容量已超出配额，请清理文件和回收站或联系管理员调整上限")

// The vault is the only writer to a managed data tree. Usage is reconstructed
// from files and recoverable trash on first access. Reading the tree must
// not hold the namespace lock. The same watch used by copy detects changes.
type quotaAccount struct {
	mu                    sync.Mutex
	used, reserved, limit int64
}

// Share a cold count across windows and uploads of the same home. An
// unlimited count is shared only with overlapping readers, never cached
// after publication. Canceling a reader cannot cancel another's writer.
type quotaScan struct {
	done    chan struct{}
	limit   int64
	account *quotaAccount
	err     error
}

type charge struct {
	account                *quotaAccount
	home                   string
	size, credit, reserved int64
}

func treeBytes(ctx context.Context, f *os.File, depth int) (int64, error) {
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	if depth > 68 {
		return 0, ErrLimit
	}
	info, e := f.Stat()
	if e != nil {
		return 0, e
	}
	if !info.IsDir() {
		if info.Size() < 0 || info.Size() > model.MaxQuota {
			return 0, ErrLimit
		}
		return info.Size(), nil
	}
	var sum int64
	for {
		names, e := f.Readdirnames(256)
		if e == io.EOF {
			return sum, nil
		}
		if e != nil {
			return 0, e
		}
		for _, name := range names {
			child, e := openAt(f, name, syscall.O_RDONLY, 0)
			if e != nil {
				return 0, e
			}
			n, e := treeBytes(ctx, child, depth+1)
			child.Close()
			if e != nil {
				return 0, e
			}
			if n > model.MaxQuota-sum {
				return 0, ErrLimit
			}
			sum += n
		}
	}
}

// Recycle-bin payloads are outside the visible namespace. Charge their
// original home even when a privileged user performed the deletion.
func trashBytes(ctx context.Context, bin *os.File, vol, home, id string) (int64, error) {
	if !trashID.MatchString(id) {
		return 0, ErrUnsafe
	}
	dir, e := directory(bin, id)
	if e != nil {
		return 0, e
	}
	defer dir.Close()
	payload, e := openAt(dir, "data", syscall.O_RDONLY, 0)
	if errors.Is(e, os.ErrNotExist) {
		return 0, nil
	} // interrupted, unpublished metadata
	if e != nil {
		return 0, e
	}
	defer payload.Close()
	info, e := openAt(dir, "info.json", syscall.O_RDONLY, 0)
	if e != nil {
		return 0, e
	}
	defer info.Close()
	var t Trashed
	if secure.Decode(io.LimitReader(info, 16384), &t) != nil || t.ID != vol+":"+id || !validTarget(t.Path) || !model.Under("/"+vol, t.Path) {
		return 0, ErrUnsafe
	}
	if !model.Under(home, t.Path) {
		return 0, nil
	}
	return treeBytes(ctx, payload, 0)
}

func (fs *FS) measureHome(ctx context.Context, home string) (int64, error) {
	select {
	case fs.scans <- struct{}{}:
		defer func() { <-fs.scans }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	f, e := fs.open(home, true)
	if e != nil {
		return 0, e
	}
	defer f.Close()
	n, e := treeBytes(ctx, f, 0)
	if e != nil {
		return 0, e
	}
	vol, _ := split(home)
	bin, e := fs.trashDir(vol, false)
	if errors.Is(e, os.ErrNotExist) {
		return n, nil
	}
	if e != nil {
		return 0, e
	}
	defer bin.Close()
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		names, e := bin.Readdirnames(128)
		if e == io.EOF {
			return n, nil
		}
		if e != nil {
			return 0, e
		}
		for _, id := range names {
			size, e := trashBytes(ctx, bin, vol, home, id)
			if e != nil {
				return 0, e
			}
			if size > model.MaxQuota-n {
				return 0, ErrLimit
			}
			n += size
		}
	}
}

func (fs *FS) Usage(ctx context.Context, user string) (int64, int64, error) {
	d := fs.store.Snapshot()
	return fs.UsageAt(ctx, d.Home(user))
}
func (fs *FS) UsageAt(ctx context.Context, home string) (int64, int64, error) {
	if home == "" {
		return 0, 0, os.ErrNotExist
	}
	a, e := fs.capacity(ctx, home, true)
	if e != nil {
		return 0, 0, e
	}
	if a.home != home || a.account == nil {
		return 0, 0, ErrChanged
	}
	a.account.mu.Lock()
	defer a.account.mu.Unlock()
	return a.account.used, a.account.reserved, nil
}

// fs.mu serializes publication, account replacement and cache invalidation.
// quotaAccount.mu is innermost. Streams can reserve space and release it
// on cancellation without holding any filesystem or upload-table locks.
func (fs *FS) capacity(ctx context.Context, p string, measure bool) (*charge, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		fs.mu.Lock()
		home, limit := fs.store.Snapshot().Capacity(p)
		a := &charge{home: home}
		if home == "" || (!measure && limit == 0) {
			fs.mu.Unlock()
			return a, nil
		}
		if q := fs.quotas[home]; q != nil && limit == q.limit && limit > 0 {
			fs.mu.Unlock()
			a.account = q
			return a, nil
		}
		if current := fs.measuring[home]; current != nil {
			fs.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-current.done:
			}
			if current.limit != limit || errors.Is(current.err, context.Canceled) || errors.Is(current.err, context.DeadlineExceeded) {
				continue
			}
			if current.err != nil {
				return nil, current.err
			}
			// Limited accounts may already have been invalidated by a
			// publication or policy change. Resolve them under the lock.
			if limit != 0 {
				continue
			}
			if root, now := fs.store.Snapshot().Capacity(p); root != home || now != limit {
				return nil, ErrChanged
			}
			a.account = current.account
			return a, nil
		}
		if fs.measuring == nil {
			fs.measuring = map[string]*quotaScan{}
		}
		scan := &quotaScan{done: make(chan struct{}), limit: limit}
		fs.measuring[home] = scan
		w := fs.watchLocked(home)
		fs.mu.Unlock()
		size, err := fs.measureHome(ctx, home)
		fs.mu.Lock()
		delete(fs.watches, w)
		root, maxBytes := fs.store.Snapshot().Capacity(p)
		if err == nil && (root != home || maxBytes != limit || len(fs.purging) > 0 || w.Changed()) {
			err = ErrChanged
		}
		if err == nil {
			a.account = &quotaAccount{used: size, limit: limit}
			if limit != 0 {
				if fs.quotas == nil {
					fs.quotas = map[string]*quotaAccount{}
				}
				fs.quotas[home] = a.account
			}
		}
		scan.account, scan.err = a.account, err
		delete(fs.measuring, home)
		close(scan.done)
		fs.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return a, nil
	}
}

func (a *charge) add(n int64) error {
	if a == nil || a.account == nil {
		return nil
	}
	if n < 0 || n > model.MaxQuota-a.size {
		return ErrQuota
	}
	q := a.account
	q.mu.Lock()
	defer q.mu.Unlock()
	want := max(int64(0), a.size+n-a.credit)
	delta := want - a.reserved
	if delta > 0 && delta > q.limit-q.used-q.reserved {
		return ErrQuota
	}
	q.reserved += delta
	a.reserved = want
	a.size += n
	return nil
}
func (a *charge) cancel() {
	if a == nil || a.account == nil {
		return
	}
	q := a.account
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reserved -= a.reserved
	a.reserved = 0
}

func (fs *FS) checkCharge(p string, a *charge) error {
	home, limit := fs.store.Snapshot().Capacity(p)
	if home != a.home {
		return ErrChanged
	}
	if limit == 0 && a.account == nil {
		return nil
	}
	if a.account == nil || a.account.limit != limit || fs.quotas[home] != a.account {
		return ErrChanged
	}
	return nil
}

// Even an error from a directory fsync may follow a successful rename.
// Recount instead of guessing whether the data became visible.
func (fs *FS) published(a *charge, e error) error {
	if a.account == nil {
		return e
	}
	q := a.account
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reserved -= a.reserved
	a.reserved = 0
	if e != nil {
		delete(fs.quotas, a.home)
		return e
	}
	q.used += a.size - a.credit
	if q.used < 0 {
		delete(fs.quotas, a.home)
	}
	return nil
}
