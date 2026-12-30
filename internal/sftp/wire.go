package sftp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// draft-ietf-secsh-filexfer-02 (OpenSSH SFTP v3).
const (
	initPacket = 1
	version    = 2
	open       = 3
	closeFile  = 4
	read       = 5
	write      = 6
	lstat      = 7
	fstat      = 8
	opendir    = 11
	readdir    = 12
	mkdir      = 14
	realpath   = 16
	stat       = 17
	status     = 101
	handle     = 102
	data       = 103
	name       = 104
	attrs      = 105

	OK          uint32 = 0
	EOF         uint32 = 1
	Missing     uint32 = 2
	Denied      uint32 = 3
	Failed      uint32 = 4
	BadRequest  uint32 = 5
	Unsupported uint32 = 8
)

type packet []byte

func (p packet) u32(n uint32) packet { return binary.BigEndian.AppendUint32(p, n) }
func (p packet) u64(n uint64) packet { return binary.BigEndian.AppendUint64(p, n) }
func (p packet) raw(b []byte) packet { return append(p.u32(uint32(len(b))), b...) }
func (p packet) str(s string) packet { return p.raw([]byte(s)) }
func (p packet) attr(v Entry) packet {
	mode := uint32(0100400)
	if v.Dir {
		mode = 0040500
	}
	if v.Writable && v.Dir {
		mode |= 0200
	}
	return p.u32(1 | 4 | 8).u64(v.Size).u32(mode).u32(v.Modified).u32(v.Modified)
}
func (p packet) entry(v Entry) packet {
	mode := "-r--------"
	if v.Dir {
		mode = "dr-x------"
		if v.Writable {
			mode = "drwx------"
		}
	}
	stamp := time.Unix(int64(v.Modified), 0).UTC().Format("Jan _2  2006")
	return p.str(v.Name).str(fmt.Sprintf("%s 1 nas nas %12d %s %s", mode, v.Size, stamp, v.Name)).attr(v)
}

type decoder struct {
	b   []byte
	bad bool
}

func (d *decoder) take(n uint32) []byte {
	if d.bad || uint64(n) > uint64(len(d.b)) {
		d.bad = true
		return nil
	}
	b := d.b[:n]
	d.b = d.b[n:]
	return b
}
func (d *decoder) u32() uint32 {
	b := d.take(4)
	if d.bad {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
func (d *decoder) u64() uint64 {
	b := d.take(8)
	if d.bad {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}
func (d *decoder) field(max uint32) []byte {
	n := d.u32()
	if n > max {
		d.bad = true
		return nil
	}
	return d.take(n)
}
func (d *decoder) text(max uint32) string {
	b := d.field(max)
	if !utf8.Valid(b) || strings.IndexByte(string(b), 0) >= 0 {
		d.bad = true
		return ""
	}
	return string(b)
}
func (d *decoder) skipAttrs() {
	// Only size, uid/gid, permissions and modification time are understood.
	// Never propagate client-provided ownership, mode or timestamps to the host.
	f := d.u32()
	if f & ^uint32(15) != 0 {
		d.bad = true
		return
	}
	for i, n := range []uint32{8, 8, 4, 8} {
		if f&(1<<i) != 0 {
			d.take(n)
		}
	}
}

func statusPacket(id, code uint32) packet {
	text := map[uint32]string{OK: "OK", EOF: "EOF", Missing: "No such file", Denied: "Permission denied", Failed: "Failure", BadRequest: "Bad message", Unsupported: "Operation unsupported"}[code]
	if text == "" {
		text = "Failure"
		code = Failed
	}
	return packet{status}.u32(id).u32(code).str(text).str("")
}

type call func(Request) (Reply, error)

func dispatch(b []byte, rpc call) (packet, error) {
	if len(b) < 5 {
		return nil, errors.New("short frame")
	}
	d := decoder{b: b[1:]}
	id := d.u32()
	var q Request
	switch b[0] {
	case realpath, stat, lstat, opendir, mkdir, open:
		q.Path = d.text(2048)
		switch b[0] {
		case realpath:
			q.Op = "realpath"
		case stat, lstat:
			q.Op = "stat"
		case opendir:
			q.Op = "opendir"
		case mkdir:
			q.Op = "mkdir"
			d.skipAttrs()
		case open:
			flags := d.u32()
			d.skipAttrs()
			switch {
			case flags == 1:
				q.Op = "open"
			// New, sequential files only. APPEND, read/write handles, access
			// without CREAT and overwrite of existing files are not offered.
			case flags & ^uint32(2|8|16|32) == 0 && flags&(2|8) == 2|8:
				q.Op = "create"
			default:
				return statusPacket(id, Denied), nil
			}
		}
	case closeFile, fstat, readdir, read, write:
		q.Handle = d.text(64)
		switch b[0] {
		case closeFile:
			q.Op = "close"
		case fstat:
			q.Op = "fstat"
		case readdir:
			q.Op = "list"
		case read:
			q.Op = "read"
			q.Offset = d.u64()
			q.Count = min(d.u32(), uint32(MaxData))
		case write:
			q.Op = "write"
			q.Offset = d.u64()
			q.Data = d.field(MaxData)
		}
	default:
		return statusPacket(id, Unsupported), nil
	}
	if d.bad || len(d.b) != 0 {
		// A malformed write must not leave a publishable prefix behind.
		if b[0] == write {
			return nil, errors.New("malformed file data")
		}
		return statusPacket(id, BadRequest), nil
	}
	r, e := rpc(q)
	if e != nil {
		return nil, e
	}
	if r.Code != OK {
		return statusPacket(id, r.Code), nil
	}
	switch b[0] {
	case opendir, open:
		if len(r.Handle) == 0 || len(r.Handle) > 64 {
			return statusPacket(id, Failed), nil
		}
		return packet{handle}.u32(id).str(r.Handle), nil
	case read:
		return packet{data}.u32(id).raw(r.Data), nil
	case stat, lstat, fstat:
		if len(r.Entries) != 1 {
			return statusPacket(id, Failed), nil
		}
		return packet{attrs}.u32(id).attr(r.Entries[0]), nil
	case readdir, realpath:
		if len(r.Entries) == 0 {
			return statusPacket(id, EOF), nil
		}
		out := packet{name}.u32(id).u32(uint32(len(r.Entries)))
		for _, v := range r.Entries {
			out = out.entry(v)
		}
		return out, nil
	default:
		return statusPacket(id, OK), nil
	}
}

func run(r io.Reader, w io.Writer, rpc call) error {
	first, e := receive(r)
	if e != nil {
		return e
	}
	if len(first) < 5 || first[0] != initPacket || binary.BigEndian.Uint32(first[1:]) < 3 {
		return errors.New("SFTP v3 required")
	}
	if e = send(w, packet{version}.u32(3)); e != nil {
		return e
	}
	for {
		b, e := receive(r)
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		reply, err := dispatch(b, rpc)
		if err != nil {
			return err
		}
		if err = send(w, reply); err != nil {
			return err
		}
	}
}
