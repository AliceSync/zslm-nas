package vault

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/model"
)

type FileRef struct {
	Path string `json:"path"`
	ETag string `json:"etag"`
}
type Work struct {
	Action    string    `json:"action"`
	Items     []FileRef `json:"items"`
	To        string    `json:"to,omitempty"`
	Format    string    `json:"format,omitempty"`
	Expected  string    `json:"expected,omitempty"`
	Selection []string  `json:"selection,omitempty"`
}
type WorkProgress struct {
	Bytes     int64  `json:"bytes"`
	Total     int64  `json:"total,omitempty"`
	Files     int    `json:"files"`
	Dirs      int    `json:"dirs"`
	Allocated int64  `json:"allocated,omitempty"`
	Stage     string `json:"stage"`
}
type Digest struct {
	Path  string `json:"path"`
	Value string `json:"value"`
	Match *bool  `json:"match,omitempty"`
}
type Member struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
	Size int64  `json:"size"`
}
type Result struct {
	WorkProgress
	Hashes  []Digest `json:"hashes,omitempty"`
	Members []Member `json:"members,omitempty"`
	Output  *FileRef `json:"output,omitempty"`
}

func (q Work) Paths() []string {
	paths := make([]string, 0, len(q.Items)+1)
	for _, item := range q.Items {
		paths = append(paths, item.Path)
	}
	if q.To != "" {
		paths = append(paths, q.To)
	}
	return paths
}

func (q Work) Validate() error {
	if len(q.Items) < 1 || len(q.Items) > 128 || len(q.Selection) > 512 {
		return ErrLimit
	}
	switch q.Action {
	case "checksum":
		size := 32
		if q.Format == "sha512" {
			size = 64
		} else if q.Format != "sha256" {
			return ErrPath
		}
		if q.Expected != "" {
			if b, e := hex.DecodeString(q.Expected); e != nil || len(b) != size || len(q.Items) != 1 {
				return errors.New("请提供与所选算法对应的完整十六进制校验值")
			}
		}
	case "size":
	case "pack":
		if (q.Format != "zip" && q.Format != "tar.gz" && q.Format != "7z") || !strings.HasSuffix(strings.ToLower(q.To), "."+q.Format) {
			return errors.New("目标名称须包含正确的压缩文件扩展名")
		}
	case "preview", "extract":
		if len(q.Items) != 1 {
			return ErrPath
		}
	default:
		return ErrPath
	}
	output := q.Action == "pack" || q.Action == "extract"
	if (output && !validTarget(q.To)) || (!output && q.To != "") || q.Action != "extract" && len(q.Selection) > 0 || q.Action != "checksum" && q.Expected != "" {
		return ErrPath
	}
	names := map[string]bool{}
	for i, item := range q.Items {
		if !model.Clean(item.Path) || item.Path == "/" || item.ETag == "" || len(item.ETag) > 128 || output && model.Under(item.Path, q.To) {
			return ErrPath
		}
		if q.Action == "pack" && names[path.Base(item.Path)] {
			return errors.New("选中的顶层名称重复，请分别打包")
		}
		names[path.Base(item.Path)] = true
		for _, prev := range q.Items[:i] {
			if model.Under(prev.Path, item.Path) || model.Under(item.Path, prev.Path) {
				return errors.New("请勿重复选取同一目录及其子项")
			}
		}
	}
	return nil
}

const maxUnpacked = int64(64 << 30)

type operation struct {
	ctx     context.Context
	fs      *FS
	who     string
	q       Work
	state   *model.State
	live    func() bool
	publish func(WorkProgress)
	result  Result
}

func (o *operation) check() error {
	if err := o.ctx.Err(); err != nil {
		return err
	}
	if !o.live() {
		return ErrChanged
	}
	return nil
}
func (o *operation) tick() {
	if o.publish != nil {
		o.publish(o.result.WorkProgress)
	}
}

type counted struct {
	op *operation
	r  io.Reader
}

func (c counted) Read(buf []byte) (int, error) {
	if e := c.op.check(); e != nil {
		return 0, e
	}
	n, e := c.r.Read(buf)
	c.op.result.Bytes += int64(n)
	c.op.tick()
	return n, e
}
func (fs *FS) Process(ctx context.Context, who string, q Work, valid func() bool, publish func(WorkProgress)) (Result, error) {
	if e := q.Validate(); e != nil {
		return Result{}, e
	}
	st := fs.store.Snapshot()
	var paths []string
	for _, x := range q.Items {
		paths = append(paths, x.Path)
	}
	watch := fs.WatchScan(strings.Join(paths, "\n"), who)
	defer watch.Close()
	op := operation{ctx: ctx, fs: fs, who: who, q: q, state: st, publish: publish}
	op.live = func() bool {
		return ctx.Err() == nil && !watch.Changed() && st == fs.store.Snapshot() && (valid == nil || valid())
	}
	err := op.run()
	if err != nil {
		return Result{}, err
	}
	if q.To != "" {
		if v, e := fs.Stat(who, q.To); e == nil {
			op.result.Output = &FileRef{v.Path, v.ETag}
		}
	} else if err = op.check(); err != nil {
		return Result{}, err
	}
	op.result.Stage = "完成"
	return op.result, nil
}

func (o *operation) run() error {
	o.result.Stage = "检查来源"
	o.tick()
	var list []Entry
	var names []string
	var nameBytes int
	for _, ref := range o.q.Items {
		if e := o.check(); e != nil {
			return e
		}
		v, e := o.fs.Stat(o.who, ref.Path)
		if e != nil {
			return e
		}
		if v.ETag != ref.ETag {
			return ErrChanged
		}
		if v.Rights&model.Read == 0 {
			return os.ErrPermission
		}
		if o.q.Action == "preview" || o.q.Action == "extract" {
			if v.Dir {
				return ErrPath
			}
			return o.unpack(v)
		}
		if v.Dir && o.q.Action == "checksum" {
			return errors.New("请选择普通文件计算校验值")
		}
		collect := func(x Entry) error {
			if e := o.check(); e != nil {
				return e
			}
			if x.Rights&model.Read == 0 {
				if o.q.Action == "size" {
					return nil
				}
				return os.ErrPermission
			}
			if o.q.Action == "size" {
				if x.Dir {
					o.result.Dirs++
				} else {
					f, now, err := o.fs.Read(o.who, x.Path)
					if err != nil {
						return err
					}
					fi, err := f.Stat()
					f.Close()
					if err != nil {
						return err
					}
					if now.ETag != x.ETag {
						return ErrChanged
					}
					o.result.Allocated += fi.Sys().(*syscall.Stat_t).Blocks * 512
					o.result.Files++
					o.result.Bytes += x.Size
				}
				o.tick()
				return nil
			}
			nameBytes += len(x.Path)
			if len(list) >= maxEntries || nameBytes > 4<<20 {
				return ErrLimit
			}
			list = append(list, x)
			names = append(names, strings.TrimPrefix(x.Path, strings.TrimSuffix(path.Dir(v.Path), "/")+"/"))
			if !x.Dir {
				o.result.Total += x.Size
				if o.q.Action == "pack" && o.result.Total > maxUnpacked {
					return ErrLimit
				}
			}
			return nil
		}
		if o.q.Action != "size" || !v.Dir {
			if e = collect(v); e != nil {
				return e
			}
		}
		if v.Dir {
			if e = o.fs.Walk(o.ctx, o.who, v.Path, 50000, collect); e != nil {
				return e
			}
		}
	}
	switch o.q.Action {
	case "size":
		return nil
	case "checksum":
		o.result.Stage = "计算校验值"
		for _, x := range list {
			var sum hash.Hash = sha256.New()
			if o.q.Format == "sha512" {
				sum = sha512.New()
			}
			if e := o.readInto(x, sum); e != nil {
				return e
			}
			d := Digest{Path: x.Path, Value: hex.EncodeToString(sum.Sum(nil))}
			if o.q.Expected != "" {
				ok := strings.EqualFold(o.q.Expected, d.Value)
				d.Match = &ok
			}
			o.result.Hashes = append(o.result.Hashes, d)
			o.result.Files++
		}
		return nil
	case "pack":
		o.result.Stage = "压缩"
		return o.pack(list, names)
	}
	return ErrPath
}

func (o *operation) readInto(x Entry, w io.Writer) error {
	if e := o.check(); e != nil {
		return e
	}
	f, v, e := o.fs.Read(o.who, x.Path)
	if e != nil {
		return e
	}
	defer f.Close()
	if x.ETag != v.ETag {
		return ErrChanged
	}
	n, e := io.Copy(w, counted{o, f})
	if e != nil {
		return e
	}
	now, e := o.fs.Stat(o.who, x.Path)
	if e != nil || n != x.Size || now.ETag != x.ETag {
		return ErrChanged
	}
	return o.check()
}

func (o *operation) writeTar(list []Entry, names []string, w io.Writer) error {
	tw := tar.NewWriter(w)
	for i, x := range list {
		if e := o.check(); e != nil {
			return e
		}
		h := tar.Header{Name: names[i], Size: x.Size, Mode: 0600, ModTime: x.Modified, Format: tar.FormatPAX}
		if x.Dir {
			h.Name += "/"
			h.Size = 0
			h.Mode = 0700
			h.Typeflag = tar.TypeDir
		}
		if e := tw.WriteHeader(&h); e != nil {
			return e
		}
		if x.Dir {
			o.result.Dirs++
		} else {
			if e := o.readInto(x, tw); e != nil {
				return e
			}
			o.result.Files++
		}
		o.tick()
	}
	return tw.Close()
}

func (o *operation) pack(list []Entry, names []string) error {
	if !canCreate(o.state, o.who, o.q.To) {
		return os.ErrPermission
	}
	ctx, cancel := context.WithCancel(o.ctx)
	defer cancel()
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	srcDone := make(chan error, 1)
	go func() { e := o.writeTar(list, names, w); w.Close(); srcDone <- e }()
	// The final stream receives EOF only after both the source and converter
	// succeed. A truncated stream must never be visible as a completed archive.
	pr, pw := io.Pipe()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		e := o.fs.convert(ctx, o.q.Format, o.q.To, r, func(out io.Reader) error { _, err := io.Copy(pw, out); return err })
		r.Close()
		if src := <-srcDone; src != nil && (e == nil || !errors.Is(src, syscall.EPIPE)) {
			e = src
		}
		pw.CloseWithError(e)
	}()
	_, err = o.fs.Put(ctx, o.who, o.q.To, pr, WriteOptions{Authorize: o.live})
	cancel()
	pr.Close()
	<-finished
	return err
}
