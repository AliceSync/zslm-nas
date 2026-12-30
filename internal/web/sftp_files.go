package web

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sftp"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

type fileSession struct {
	app     *Server
	who     string
	rev     uint64
	grant   model.SFTPDevice
	handles map[string]*fileHandle
}
type fileHandle struct {
	path      string
	tag       string
	dir       bool
	cursor    string
	done      bool
	pipe      *io.PipeWriter
	committed chan error
	offset    uint64
}

func (f *fileSession) active() bool {
	snapshot := f.app.store.Snapshot()
	u := snapshot.Users[f.who]
	if !snapshot.SFTPEnabled || u.Disabled || u.Revision != f.rev || !f.grant.Active(time.Now()) || !snapshot.Can(f.who, f.grant.Root, model.Browse) {
		return false
	}
	for _, key := range u.SFTP {
		if key == f.grant {
			return true
		}
	}
	return false
}

func (f *fileSession) scoped(raw string) (string, string, error) {
	if len(raw) > 2048 || !utf8.ValidString(raw) || strings.Contains(raw, "\\") {
		return "", "", vault.ErrPath
	}
	for _, p := range strings.Split(raw, "/") {
		if p == ".." {
			return "", "", vault.ErrPath
		}
	}
	rel := path.Clean("/" + raw)
	full := path.Join(f.grant.Root, rel)
	if f.grant.Root == "/" || !model.Clean(full) || !model.Under(f.grant.Root, full) {
		return "", "", vault.ErrPath
	}
	return full, rel, nil
}
func (f *fileSession) entry(e vault.Entry) sftp.Entry {
	return sftp.Entry{Name: e.Name, Dir: e.Dir, Size: uint64(max(0, e.Size)), Modified: uint32(max(0, min(e.Modified.Unix(), 1<<32-1))), Writable: f.grant.Mode == "add" && e.Rights&model.Create != 0}
}
func (f *fileSession) addHandle(h *fileHandle) sftp.Reply {
	id := secure.Random(16)
	f.handles[id] = h
	return sftp.Reply{Handle: id}
}

// A file is only published on successful CLOSE. A write error invalidates
// the entire handle, even if the client sends CLOSE after the error.
func (f *fileSession) finish(id string, commit bool) error {
	h := f.handles[id]
	if h == nil {
		return os.ErrInvalid
	}
	delete(f.handles, id)
	if h.pipe == nil {
		return nil
	}
	if commit {
		h.pipe.Close()
	} else {
		h.pipe.CloseWithError(context.Canceled)
	}
	err := <-h.committed
	f.app.audit.record(f.who, "sftp", "SFTP 新增文件", h.path, err == nil)
	return err
}
func (f *fileSession) abort() {
	for k := range f.handles {
		_ = f.finish(k, false)
	}
}
func (f *fileSession) create(ctx context.Context, p string) (sftp.Reply, error) {
	s := f.app
	if f.grant.Mode != "add" || p == f.grant.Root || !s.store.Snapshot().Can(f.who, path.Dir(p), model.Browse|model.Create) || !s.store.Snapshot().Can(f.who, p, model.Create) {
		return sftp.Reply{}, os.ErrPermission
	}
	if _, e := s.files.Stat(f.who, p); !errors.Is(e, os.ErrNotExist) {
		return sftp.Reply{}, os.ErrPermission
	}
	if !s.writeGate.TryRLock() {
		return sftp.Reply{}, vault.ErrBusy
	}
	if s.stopping {
		s.writeGate.RUnlock()
		return sftp.Reply{}, vault.ErrBusy
	}
	select {
	case s.sftp.writers <- struct{}{}:
	default:
		s.writeGate.RUnlock()
		return sftp.Reply{}, vault.ErrBusy
	}
	reader, writer := io.Pipe()
	h := &fileHandle{path: p, pipe: writer, committed: make(chan error, 1)}
	go func() {
		// Put holds no policy lock while waiting for the next frame.
		stop := context.AfterFunc(ctx, func() { reader.CloseWithError(ctx.Err()) })
		_, e := s.files.Put(ctx, f.who, p, reader, vault.WriteOptions{Authorize: f.active})
		stop()
		reader.CloseWithError(e)
		<-s.sftp.writers
		s.writeGate.RUnlock()
		h.committed <- e
	}()
	return f.addHandle(h), nil
}
func (f *fileSession) call(ctx context.Context, r sftp.Request) (sftp.Reply, error) {
	s := f.app
	var out sftp.Reply
	if !f.active() || r.Auth != "" || ctx.Err() != nil {
		return out, os.ErrPermission
	}
	if len(f.handles) >= 16 && (r.Op == "open" || r.Op == "opendir" || r.Op == "create") {
		return out, vault.ErrLimit
	}
	switch r.Op {
	case "realpath", "stat", "open", "opendir", "create", "mkdir":
		p, relative, e := f.scoped(r.Path)
		if e != nil {
			return out, e
		}
		if r.Op == "mkdir" {
			if f.grant.Mode != "add" || p == f.grant.Root {
				return out, os.ErrPermission
			}
			if !s.writeGate.TryRLock() {
				return out, vault.ErrBusy
			}
			defer s.writeGate.RUnlock()
			if s.stopping {
				return out, vault.ErrBusy
			}
			e = s.files.MkdirAuthorized(f.who, p, f.active)
			s.audit.record(f.who, "sftp", "SFTP 新建目录", p, e == nil)
			return out, e
		}
		if r.Op == "create" {
			return f.create(ctx, p)
		}
		ent, e := s.files.Stat(f.who, p)
		if e != nil {
			return out, e
		}
		if r.Op == "realpath" || r.Op == "stat" {
			info := f.entry(ent)
			if r.Op == "realpath" {
				info.Name = relative
			}
			return sftp.Reply{Entries: []sftp.Entry{info}}, nil
		}
		if (r.Op == "opendir") != ent.Dir || !ent.Dir && ent.Rights&model.Read == 0 {
			return out, os.ErrPermission
		}
		if !ent.Dir {
			s.audit.record(f.who, "sftp", "SFTP 读取文件", p, true)
		}
		return f.addHandle(&fileHandle{path: p, tag: ent.ETag, dir: ent.Dir}), nil
	}
	h := f.handles[r.Handle]
	if h == nil {
		return out, os.ErrPermission
	}
	switch r.Op {
	case "close":
		return out, f.finish(r.Handle, true)
	case "write":
		if h.pipe == nil {
			return out, os.ErrPermission
		}
		if r.Offset != h.offset || len(r.Data) > sftp.MaxData || r.Offset+uint64(len(r.Data)) > uint64(vault.MaxFile) {
			_ = f.finish(r.Handle, false)
			return out, os.ErrInvalid
		}
		if _, err := h.pipe.Write(r.Data); err != nil {
			_ = f.finish(r.Handle, false)
			return out, err
		}
		h.offset += uint64(len(r.Data))
		return out, nil
	case "fstat":
		if h.pipe != nil {
			return sftp.Reply{Entries: []sftp.Entry{{Size: h.offset}}}, nil
		}
		ent, e := s.files.Stat(f.who, h.path)
		if e != nil || ent.ETag != h.tag {
			return out, vault.ErrChanged
		}
		out.Entries = []sftp.Entry{f.entry(ent)}
		return out, nil
	case "list":
		if !h.dir {
			return out, os.ErrPermission
		}
		if h.done {
			return out, io.EOF
		}
		page, e := s.files.Page(ctx, f.who, h.path, h.cursor, 64)
		if e != nil {
			return out, e
		}
		if page.Current.ETag != h.tag {
			return out, vault.ErrChanged
		}
		h.cursor = page.Next
		h.done = page.Next == ""
		for _, v := range page.Items {
			out.Entries = append(out.Entries, f.entry(v))
		}
		if len(out.Entries) == 0 {
			return out, io.EOF
		}
		return out, nil
	case "read":
		if h.dir || h.pipe != nil || r.Count == 0 || r.Count > sftp.MaxData || r.Offset > 1<<63-1 {
			return out, os.ErrInvalid
		}
		// Re-open through the vault and verify the object version on every
		// block. An open file cannot outlive a revoked ACL or detached volume.
		file, ent, e := s.files.Read(f.who, h.path)
		if e != nil {
			return out, e
		}
		defer file.Close()
		if ent.ETag != h.tag {
			return out, vault.ErrChanged
		}
		data := make([]byte, r.Count)
		n, e := file.ReadAt(data, int64(r.Offset))
		if n > 0 && e == io.EOF {
			e = nil
		}
		return sftp.Reply{Data: data[:n]}, e
	}
	return out, os.ErrPermission
}
