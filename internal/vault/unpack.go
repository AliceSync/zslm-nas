package vault

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

var errBadArchive = errors.New("压缩包损坏或格式不支持，请使用未加密的 ZIP、TAR.GZ 或 7z 文件")
var errDuplicate = errors.New("压缩包包含重复名称或文件与目录冲突")
var errChoice = errors.New("选择的项目不在此压缩包中，请重新预览")

func checkMagic(f *os.File) error {
	var b [6]byte
	if _, e := f.ReadAt(b[:], 0); e != nil {
		return errBadArchive
	}
	if bytes.HasPrefix(b[:], []byte("PK\x03\x04")) || bytes.HasPrefix(b[:], []byte("PK\x05\x06")) ||
		bytes.HasPrefix(b[:], []byte{31, 139, 8}) || string(b[:]) == "7z\xbc\xaf\x27\x1c" {
		return nil
	}
	return errBadArchive
}

type manifest struct {
	nodes map[string]byte // i = implicit parent, d = directory, f = file
	bytes int64
	names int
}

func (m *manifest) add(h *tar.Header, base string) (Member, error) {
	var item Member
	if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir || h.Linkname != "" || h.Size < 0 {
		return item, ErrUnsafe
	}
	name := h.Name
	if h.Typeflag == tar.TypeDir {
		if h.Size != 0 {
			return item, ErrUnsafe
		}
		name = strings.TrimSuffix(name, "/")
	}
	// The decoder preserves absolute paths. Reject them before any cleaning.
	if strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	if name == "" || strings.Contains(name, ":") || !model.Clean(base+"/"+name) || strings.Count(name, "/") >= 48 {
		return item, ErrPath
	}
	if m.nodes == nil {
		m.nodes = make(map[string]byte)
	}
	dir := h.Typeflag == tar.TypeDir
	if old := m.nodes[name]; old != 0 && (!dir || old != 'i') {
		return item, errDuplicate
	}
	m.nodes[name] = 'f'
	if dir {
		m.nodes[name] = 'd'
	}
	m.names += len(name)
	for p := path.Dir(name); p != "."; p = path.Dir(p) {
		switch m.nodes[p] {
		case 'f':
			return item, errDuplicate
		case 0:
			m.nodes[p] = 'i'
			m.names += len(p)
		}
	}
	if len(m.nodes) > maxEntries || m.names > 4<<20 || h.Size > maxUnpacked-m.bytes {
		return item, ErrLimit
	}
	m.bytes += h.Size
	return Member{name, dir, h.Size}, nil
}

func (o *operation) unpack(entry Entry) error {
	f, v, e := o.fs.Read(o.who, entry.Path)
	if e != nil {
		return e
	}
	defer f.Close()
	if v.ETag != entry.ETag {
		return ErrChanged
	}
	if e = checkMagic(f); e != nil {
		return e
	}
	if o.q.Action == "preview" {
		o.result.Stage = "验证压缩包"
		return o.decode(f, nil, nil, entry)
	}
	to := o.q.To
	select {
	case o.fs.slots <- struct{}{}:
		defer func() { <-o.fs.slots }()
	case <-o.ctx.Done():
		return o.ctx.Err()
	}
	o.fs.mu.RLock()
	parent, e := o.fs.target(o.who, to, "")
	o.fs.mu.RUnlock()
	if e != nil {
		return e
	}
	defer parent.Close()
	budget, e := o.fs.capacity(o.ctx, to, false)
	if e != nil {
		return e
	}
	defer budget.cancel()
	stage, e := o.fs.staging(to)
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
	o.result.Stage = "解压到临时目录"
	if e = o.decode(f, dst, budget, entry); e != nil {
		return e
	}
	if e = dst.Sync(); e != nil {
		return e
	}
	o.fs.mu.Lock()
	defer o.fs.mu.Unlock()
	if e = o.check(); e != nil {
		return e
	}
	current, err := o.fs.stat(o.who, v.Path, o.state)
	if err != nil || current.ETag != v.ETag {
		return ErrChanged
	}
	d, e := o.fs.target(o.who, to, "")
	if e != nil {
		return e
	}
	defer d.Close()
	before, a := parent.Stat()
	after, b := d.Stat()
	if a != nil || b != nil || !os.SameFile(before, after) {
		return ErrChanged
	}
	if e = o.fs.checkCharge(to, budget); e != nil {
		return e
	}
	o.fs.invalidate(to)
	return o.fs.published(budget, rename(stage, tmp, d, path.Base(to), false))
}

func (o *operation) decode(f, dst *os.File, budget *charge, entry Entry) error {
	base := o.q.To
	if dst == nil {
		base = "/archive"
	}
	chosen := map[string]bool{}
	for _, name := range o.q.Selection {
		if !model.Clean(base + "/" + name) {
			return ErrPath
		}
		if _, ok := chosen[name]; ok {
			return errChoice
		}
		chosen[name] = false
	}
	var m manifest
	e := o.fs.convert(o.ctx, "pax", "", f, func(raw io.Reader) error {
		stream := &io.LimitedReader{R: raw, N: min(maxUnpacked, entry.Size*4096+(64<<20)) + (64 << 20)}
		tr := tar.NewReader(stream)
		for {
			if e := o.check(); e != nil {
				return e
			}
			h, e := tr.Next()
			if e == io.EOF {
				// Require complete process output, including archive padding. A damaged
				// stream or decoder error must invalidate the entire staged result.
				if _, e = io.Copy(io.Discard, stream); e != nil {
					return e
				}
				if stream.N == 0 {
					return ErrLimit
				}
				break
			}
			if e != nil {
				return errBadArchive
			}
			if h.Typeflag == tar.TypeDir && (h.Name == "./" || h.Name == ".") && h.Size == 0 {
				continue
			}
			item, e := m.add(h, base)
			if e != nil {
				return e
			}
			if m.bytes > entry.Size*4096+(64<<20) {
				return ErrLimit
			}
			include := len(chosen) == 0
			for p := item.Name; p != "."; p = path.Dir(p) {
				if _, ok := chosen[p]; ok {
					chosen[p] = true
					include = true
				}
			}
			if dst == nil {
				o.result.Members = append(o.result.Members, item)
			}
			if include && item.Dir {
				o.result.Dirs++
			} else if include {
				o.result.Files++
			}
			r := counted{o, tr}
			if include && dst != nil {
				if e = o.writeMember(dst, budget, item, r); e != nil {
					return e
				}
			} else if n, e := io.Copy(io.Discard, r); e != nil || n != item.Size {
				if e != nil {
					return e
				}
				return errBadArchive
			}
			o.tick()
		}
		for _, found := range chosen {
			if !found {
				return errChoice
			}
		}
		return o.check()
	})
	if e != nil {
		return e
	}
	if len(m.nodes) == 0 {
		return errors.New("压缩包为空")
	}
	if dst == nil {
		v, e := o.fs.Stat(o.who, entry.Path)
		if e != nil || v.ETag != entry.ETag {
			return ErrChanged
		}
	}
	return nil
}

func (o *operation) writeMember(root *os.File, budget *charge, item Member, r io.Reader) error {
	parts := strings.Split(item.Name, "/")
	d := root
	defer func() {
		if d != root {
			d.Close()
		}
	}()
	target := o.q.To
	for idx, name := range parts {
		if err := o.check(); err != nil {
			return err
		}
		target += "/" + name
		if !canCreate(o.state, o.who, target) {
			return os.ErrPermission
		}
		if idx == len(parts)-1 && !item.Dir {
			f, e := openAt(d, name, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0600)
			if e != nil {
				return e
			}
			n, e := stream(o.ctx, f, r, WriteOptions{Authorize: o.live, Limit: item.Size, budget: budget})
			if e = errors.Join(e, f.Close()); e != nil {
				return e
			}
			if n != item.Size {
				return errBadArchive
			}
			return d.Sync()
		}
		if e := makeDir(d, name); e != nil && !errors.Is(e, os.ErrExist) {
			return e
		}
		next, e := directory(d, name)
		if e != nil {
			return e
		}
		if d != root {
			d.Close()
		}
		d = next
	}
	return nil
}
