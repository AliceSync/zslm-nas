package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Chunks are held privately on the target volume. Restart and logout
// deliberately end resumability. Neither the browser nor the network gets
// a reusable capability to the staging directory.
const ChunkSize = 8 << 20
const maxUnfinished = 8
const uploadIdle = 30 * time.Minute

var ErrBusy = errors.New("有分块正在处理或未完成的上传过多，请稍后重试或清理待续传项目")

type Progress struct {
	ID      string    `json:"id"`
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	Offset  int64     `json:"offset"`
	Chunk   int       `json:"chunk"`
	Prefix  string    `json:"prefix"`
	SHA256  string    `json:"sha256,omitempty"`
	Updated time.Time `json:"updated"`
}

type pendingUpload struct {
	budget *charge
	Progress
	owner, who, tmp     string
	parent, stage, file *os.File
	sum                 hash.Hash
	busy, cancelled     bool
}
type Uploads struct {
	fs    *FS
	mu    sync.Mutex
	items map[string]*pendingUpload
}

func NewUploads(fs *FS) *Uploads { return &Uploads{fs: fs, items: map[string]*pendingUpload{}} }

func (u *Uploads) Begin(owner, who, p string, size int64) (Progress, error) {
	if owner == "" || !validTarget(p) {
		return Progress{}, ErrPath
	}
	if size <= 0 || size > MaxFile {
		return Progress{}, ErrLimit
	}
	if !canCreate(u.fs.store.Snapshot(), who, p) {
		return Progress{}, os.ErrPermission
	}
	budget, err := u.fs.capacity(context.Background(), p, false)
	if err != nil {
		return Progress{}, err
	}
	// When both locks are needed, acquire the vault before the table. No
	// body read or client write occurs under either lock.
	u.fs.mu.RLock()
	defer u.fs.mu.RUnlock()
	if err = u.fs.checkCharge(p, budget); err != nil {
		return Progress{}, err
	}
	parent, e := u.fs.target(who, p, "")
	if e != nil {
		return Progress{}, e
	}
	keep := false
	defer func() {
		if !keep {
			budget.cancel()
			parent.Close()
		}
	}()
	u.mu.Lock()
	defer u.mu.Unlock()
	active, owned := 0, 0
	for _, j := range u.items {
		if j.SHA256 != "" {
			continue
		}
		active++
		if j.owner == owner {
			if j.Path == p {
				if j.who != who || j.cancelled || j.Size != size {
					return Progress{}, ErrChanged
				}
				a, e1 := j.parent.Stat()
				b, e2 := parent.Stat()
				if e1 != nil || e2 != nil || !os.SameFile(a, b) {
					return Progress{}, ErrChanged
				}
				return j.Progress, nil
			}
		}
		if j.who == who {
			owned++
		}
	}
	if active >= maxUnfinished || owned >= 2 {
		return Progress{}, ErrBusy
	}
	if e = budget.add(size); e != nil {
		return Progress{}, e
	}
	_, free, e := available(parent)
	if e != nil {
		return Progress{}, e
	}
	if free < size+MinReserve {
		return Progress{}, ErrSpace
	}
	stage, e := u.fs.staging(p)
	if e != nil {
		return Progress{}, e
	}
	tmp := "pending-" + secure.Random(16)
	file, e := openAt(stage, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		stage.Close()
		return Progress{}, e
	}
	keep = true
	zero := [32]byte{}
	st := Progress{ID: secure.Random(24), Path: p, Size: size, Chunk: ChunkSize, Prefix: hex.EncodeToString(zero[:]), Updated: time.Now().UTC()}
	u.items[st.ID] = &pendingUpload{budget: budget, Progress: st, owner: owner, who: who, tmp: tmp, parent: parent, stage: stage, file: file, sum: sha256.New()}
	return st, nil
}

func (j *pendingUpload) close() {
	if j.file == nil {
		return
	}
	j.budget.cancel()
	j.file.Close()
	remove(j.stage, j.tmp, false)
	j.parent.Close()
	j.stage.Close()
	j.file = nil
	j.stage = nil
	j.parent = nil
	j.sum = nil
}
func (u *Uploads) visible(j *pendingUpload, owner string) bool {
	if j == nil || owner == "" || j.owner != owner || j.cancelled {
		return false
	}
	s := u.fs.store.Snapshot()
	return j.SHA256 != "" && s.Can(j.who, j.Path, model.Browse) || j.SHA256 == "" && canCreate(s, j.who, j.Path)
}
func (u *Uploads) Get(owner, id string) (Progress, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	j := u.items[id]
	if !u.visible(j, owner) {
		return Progress{}, os.ErrPermission
	}
	return j.Progress, nil
}
func (u *Uploads) List(owner string) []Progress {
	u.mu.Lock()
	defer u.mu.Unlock()
	rows := []Progress{}
	for _, j := range u.items {
		if j.SHA256 == "" && u.visible(j, owner) {
			rows = append(rows, j.Progress)
		}
	}
	sort.Slice(rows, func(i, k int) bool { return rows[i].Updated.After(rows[k].Updated) })
	return rows
}
func (u *Uploads) Cancel(owner, id string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	j := u.items[id]
	if j == nil || owner == "" || j.owner != owner || j.SHA256 != "" {
		return "", os.ErrPermission
	}
	u.cancel(j)
	return j.Path, nil
}
func (u *Uploads) cancel(j *pendingUpload) {
	j.cancelled = true
	if !j.busy {
		j.close()
		delete(u.items, j.ID)
	}
}

func (u *Uploads) Sweep(valid func(string) bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, j := range u.items {
		ttl := uploadIdle
		if j.SHA256 != "" {
			ttl = 5 * time.Minute
		}
		if !valid(j.owner) || time.Since(j.Updated) > ttl || !u.visible(j, j.owner) {
			u.cancel(j)
		}
	}
}

// Keep a small set of completion receipts for clients that lost the final
// HTTP response. Receipt lookup is bound to the exact originating session.
func (u *Uploads) pruneReceipts() {
	var receipts []*pendingUpload
	for _, j := range u.items {
		if j.SHA256 != "" {
			receipts = append(receipts, j)
		}
	}
	if len(receipts) <= 32 {
		return
	}
	sort.Slice(receipts, func(i, k int) bool { return receipts[i].Updated.After(receipts[k].Updated) })
	for _, j := range receipts[32:] {
		delete(u.items, j.ID)
	}
}

// Each frame is an exact compare-and-append against offset and the digest
// of the previously acknowledged chunks. A failed frame advances nothing.
func (u *Uploads) Append(ctx context.Context, owner, id string, offset, length int64, prefix, digest string, r io.Reader, authorized func() bool) (Progress, error) {
	u.mu.Lock()
	j := u.items[id]
	if !u.visible(j, owner) {
		u.mu.Unlock()
		return Progress{}, os.ErrPermission
	}
	if j.busy {
		u.mu.Unlock()
		return Progress{}, ErrBusy
	}
	if j.SHA256 != "" || j.Offset != offset || j.Prefix != prefix || length != min(int64(ChunkSize), j.Size-offset) || !secure.Hex(digest, 32) {
		u.mu.Unlock()
		return Progress{}, ErrChanged
	}
	j.busy = true
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		j.busy = false
		if j.cancelled {
			u.cancel(j)
		}
		u.mu.Unlock()
	}()
	select {
	case u.fs.slots <- struct{}{}:
		defer func() { <-u.fs.slots }()
	case <-ctx.Done():
		return Progress{}, ctx.Err()
	}
	if authorized == nil || !authorized() {
		return Progress{}, os.ErrPermission
	}
	data := make([]byte, int(length))
	if _, err := io.ReadFull(r, data); err != nil {
		return Progress{}, err
	}
	chunk := sha256.Sum256(data)
	if hex.EncodeToString(chunk[:]) != digest {
		return Progress{}, ErrHash
	}
	head, _ := hex.DecodeString(prefix)
	next := sha256.Sum256(append(head, chunk[:]...))
	if e := ctx.Err(); e != nil {
		return Progress{}, e
	}
	u.mu.Lock()
	ok := u.visible(j, owner)
	u.mu.Unlock()
	if !ok || !authorized() {
		return Progress{}, os.ErrPermission
	}
	_, free, err := available(j.file)
	if err != nil {
		return Progress{}, err
	}
	if free < MinReserve+length {
		return Progress{}, ErrSpace
	}
	if _, err = j.file.WriteAt(data, offset); err != nil {
		return Progress{}, err
	}
	if err = j.file.Sync(); err != nil {
		return Progress{}, err
	}
	final := offset+length == j.Size
	// Revalidate every target after the potentially slow read. A renamed
	// parent, remounted disk, conflicting writer or revocation stops publish.
	if final {
		u.fs.mu.Lock()
		defer u.fs.mu.Unlock()
	} else {
		u.fs.mu.RLock()
		defer u.fs.mu.RUnlock()
	}
	cur, err := u.fs.target(j.who, j.Path, "")
	if err != nil {
		return Progress{}, err
	}
	defer cur.Close()
	a, e1 := j.parent.Stat()
	b, e2 := cur.Stat()
	if e1 != nil || e2 != nil || !os.SameFile(a, b) {
		return Progress{}, ErrChanged
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return Progress{}, err
	}
	if !u.visible(j, owner) || !authorized() {
		return Progress{}, os.ErrPermission
	}
	if err = u.fs.checkCharge(j.Path, j.budget); err != nil {
		j.cancelled = true
		return Progress{}, err
	}
	if final {
		u.fs.invalidate(j.Path)
		if err = u.fs.published(j.budget, rename(j.stage, j.tmp, cur, path.Base(j.Path), false)); err != nil {
			j.cancelled = true
			return Progress{}, err
		}
	}
	j.sum.Write(data)
	j.Offset += length
	j.Prefix = hex.EncodeToString(next[:])
	j.Updated = time.Now().UTC()
	if final {
		j.SHA256 = hex.EncodeToString(j.sum.Sum(nil))
		j.close()
		u.pruneReceipts()
	}
	return j.Progress, nil
}

// PendingVolume is internal to the storage coordinator. A paused upload
// holds descriptors on the target volume. Never expose other users' IDs.
func (u *Uploads) PendingVolume(name string, discard bool) []string {
	if u == nil || name == "local" || !model.Name(name) {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var ids []string
	for _, j := range u.items {
		if j.SHA256 != "" || !model.Under("/"+name, j.Path) {
			continue
		}
		ids = append(ids, j.ID)
		if discard {
			u.cancel(j)
		}
	}
	sort.Strings(ids)
	return ids
}
