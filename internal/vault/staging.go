package vault

import (
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/AliceSync/zslm-nas/internal/model"
)

const stagingName = ".zslmnas-staging"

var stagedName = regexp.MustCompile("^(pending|copy)-[0-9a-f]{32}$")

// Staging is per volume and outside any directory that clients can rename.
// The application owns an exclusive state lock. On the first write after a
// restart, clean only known unpublished entries in this reserved directory.
func (fs *FS) staging(p string) (*os.File, error) {
	vol, _ := split(p)
	root, e := fs.open("/"+vol, true)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	fs.stageMu.Lock()
	defer fs.stageMu.Unlock()
	if e = makeDir(root, stagingName); e != nil && !errors.Is(e, os.ErrExist) {
		return nil, e
	}
	d, e := directory(root, stagingName)
	if e != nil {
		return nil, e
	}
	fi, e := d.Stat()
	if e != nil {
		d.Close()
		return nil, e
	}
	if prev := fs.prepared[vol]; prev != nil && os.SameFile(prev, fi) {
		return d, nil
	}
	// At most eight transfers can be active. Recovery is deliberately bounded.
	names, e := d.Readdirnames(1024)
	if e != nil && !errors.Is(e, io.EOF) {
		d.Close()
		return nil, e
	}
	for _, name := range names {
		if stagedName.MatchString(name) {
			if e = purge(d, name, 0); e != nil {
				d.Close()
				return nil, e
			}
		}
	}
	if e = d.Sync(); e != nil {
		d.Close()
		return nil, e
	}
	fs.prepared[vol] = fi
	return d, nil
}

// TreeWatch tracks a source during an operation. Invalidation
// runs under fs.mu at publication time, including for changes to descendants.
type TreeWatch struct {
	scanner string
	fs      *FS
	source  string
	changed atomic.Bool
}

func (fs *FS) invalidate(p string) {
	fs.changes.Add(1)
	// Coarse filesystem timestamps (including rapid ext4 updates in VMs)
	// cannot distinguish every mkdir or rename. Version the parent under
	// fs.mu. On bounded-cache eviction invalidate all old directory cursors.
	fs.dirEpoch++
	if fs.dirVersions == nil || len(fs.dirVersions) >= 4096 {
		fs.dirVersions = make(map[string]uint64)
		if fs.dirEpoch > 1 {
			fs.dirFloor = fs.dirEpoch
		}
	}
	fs.dirVersions[path.Dir(p)] = fs.dirEpoch
	for w := range fs.watches {
		for source := range strings.SplitSeq(w.source, "\n") {
			if model.Under(source, p) || model.Under(p, source) {
				if w.scanner != "" && model.Under(source, p) && !fs.store.Snapshot().Can(w.scanner, p, model.Browse) {
					continue
				}
				w.changed.Store(true)
				break
			}
		}
	}
}

// Watch rejects a mixed copy or plugin report when another NAS operation
// modifies the source subtree. Operations outside that subtree remain parallel.
func (fs *FS) WatchScan(p, principal string) *TreeWatch {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	w := fs.watchLocked(p)
	w.scanner = principal
	return w
}
func (fs *FS) Watch(p string) *TreeWatch {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.watchLocked(p)
}
func (fs *FS) watchLocked(p string) *TreeWatch {
	w := &TreeWatch{source: p, fs: fs}
	fs.watches[w] = struct{}{}
	return w
}
func (w *TreeWatch) Changed() bool { return w.changed.Load() }
func (w *TreeWatch) Close() {
	if w == nil {
		return
	}
	w.fs.mu.Lock()
	defer w.fs.mu.Unlock()
	delete(w.fs.watches, w)
}
