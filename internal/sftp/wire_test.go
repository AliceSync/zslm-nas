package sftp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWireRoundTrip(t *testing.T) {
	var stream, output bytes.Buffer
	dataPacket := []byte{1, 3, 8, 22}
	for _, p := range []packet{
		packet{initPacket}.u32(6),
		packet{realpath}.u32(4).str("."),
		packet{open}.u32(9).str("文档.bin").u32(2 | 8 | 16).u32(4).u32(0777),
		packet{write}.u32(12).str("h").u64(0).raw(dataPacket),
		packet{closeFile}.u32(14).str("h"),
	} {
		if e := send(&stream, p); e != nil {
			t.Fatal(e)
		}
	}
	var seen []string
	err := run(&stream, &output, func(q Request) (Reply, error) {
		seen = append(seen, q.Op)
		switch q.Op {
		case "realpath":
			return Reply{Entries: []Entry{{Name: "/", Dir: true}}}, nil
		case "create":
			if q.Path != "文档.bin" {
				t.Fatalf("bad path %q", q.Path)
			}
			return Reply{Handle: "h"}, nil
		case "write":
			if q.Handle != "h" || q.Offset != 0 || !bytes.Equal(q.Data, dataPacket) {
				t.Fatalf("bad write %+v", q)
			}
		case "close":
		default:
			t.Fatalf("unexpected %s", q.Op)
		}
		return Reply{}, nil
	})
	if err != nil || strings.Join(seen, ",") != "realpath,create,write,close" {
		t.Fatal(seen, err)
	}
	for _, want := range []packet{packet{version}.u32(3), packet{name}.u32(4).u32(1).entry(Entry{Name: "/", Dir: true}), packet{handle}.u32(9).str("h"), statusPacket(12, OK), statusPacket(14, OK)} {
		got, e := receive(&output)
		if e != nil || !bytes.Equal(got, want) {
			t.Fatalf("response %x want %x: %v", got, want, e)
		}
	}
	if output.Len() != 0 {
		t.Error("extra responses")
	}
}

func TestRejectUnsupportedAndIncomplete(t *testing.T) {
	never := func(q Request) (Reply, error) {
		t.Fatalf("unvalidated request: %s", q.Op)
		return Reply{}, os.ErrPermission
	}
	for _, x := range []struct {
		p      packet
		status uint32
	}{
		{packet{13}.u32(3).str("file"), Unsupported},
		{packet{open}.u32(3).str("file").u32(1 | 2 | 8).u32(0), Denied},
		{packet{open}.u32(3).str("file").u32(2 | 4 | 8).u32(0), Denied},
		{packet{open}.u32(3).str("file").u32(2).u32(0), Denied},
		{packet{open}.u32(3).str("file").u32(2 | 8).u32(1 << 31), BadRequest},
		{packet{mkdir}.u32(3).str("x").u32(8).u32(1), BadRequest},
		{packet{stat}.u32(3).str("bad\x00name"), BadRequest},
		{packet{stat}.u32(3).str("bad\xffname"), BadRequest},
		{packet{stat}.u32(3).u32(1 << 30), BadRequest},
		{packet{realpath}.u32(3).str(".").u32(0), BadRequest},
		{packet{read}.u32(3).str(strings.Repeat("x", 65)).u64(0).u32(4), BadRequest},
	} {
		out, err := dispatch(x.p, never)
		if err != nil || !bytes.Equal(out, statusPacket(3, x.status)) {
			t.Fatalf("reply %x %v", out, err)
		}
	}
	for _, p := range []packet{
		{}, {write}, packet{write}.u32(1).str("h").u64(0).raw([]byte("a")).u32(0),
		packet{write}.u32(1).str("h").u64(0).u32(MaxData + 1),
	} {
		if _, e := dispatch(p, never); e == nil {
			t.Error("invalid write left session open")
		}
	}
	for _, p := range []packet{packet{initPacket}.u32(2), packet{open}.u32(3), {initPacket}} {
		var b bytes.Buffer
		if e := send(&b, p); e != nil {
			t.Fatal(e)
		}
		if run(&b, io.Discard, never) == nil {
			t.Error("accepted bad handshake")
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 1, nil }
func TestBrokerMessageBounds(t *testing.T) {
	for _, p := range []uint32{0, 1, maxFrame + 1, 1 << 31} {
		if _, err := receive(bytes.NewReader(binary.BigEndian.AppendUint32(nil, p))); err == nil {
			t.Fatal("bodyless packet")
		}
	}
	if !errors.Is(send(shortWriter{}, []byte("x")), io.ErrShortWrite) {
		t.Fatal("lost length field")
	}
	var b bytes.Buffer
	if send(&b, nil) == nil || send(&b, make([]byte, maxFrame+1)) == nil || b.Len() != 0 {
		t.Fatal("invalid size sent")
	}
	if send(&b, []byte("{\"op\":\"key\",\"extra\":true}")) != nil || ReadMessage(&b, &Request{}) == nil {
		t.Fatal("unknown broker field")
	}
	in := Request{Op: "write", Handle: "a", Offset: 1 << 60, Data: bytes.Repeat([]byte{0xff}, MaxData)}
	var got Request
	if WriteMessage(&b, in) != nil || ReadMessage(&b, &got) != nil || got.Offset != in.Offset || !bytes.Equal(in.Data, got.Data) {
		t.Error("lost full-size block")
	}
}

func TestBrokerCloseEndsIdleClient(t *testing.T) {
	server, worker := net.Pipe()
	defer server.Close()
	in, write := io.Pipe()
	defer write.Close()
	out, read := io.Pipe()
	defer out.Close()
	defer read.Close()
	done := make(chan error, 1)
	go func() { done <- bridge(t.Context(), worker, in, read) }()
	if e := send(write, packet{initPacket}.u32(3)); e != nil {
		t.Fatal(e)
	}
	if b, e := receive(out); e != nil || !bytes.Equal(b, packet{version}.u32(3)) {
		t.Fatalf("init %x %v", b, e)
	}
	if e := send(write, packet{realpath}.u32(5).str(".")); e != nil {
		t.Fatal(e)
	}
	var q Request
	if ReadMessage(server, &q) != nil || q.Path != "." || q.Op != "realpath" {
		t.Fatal(q)
	}
	if WriteMessage(server, Reply{Code: Denied}) != nil {
		t.Fatal("reply")
	}
	if b, e := receive(out); e != nil || !bytes.Equal(b, statusPacket(5, Denied)) {
		t.Fatalf("status %x %v", b, e)
	}
	server.Close()
	select {
	case <-time.After(3 * time.Second):
		t.Fatal("idle session remained after revocation")
	case <-done:
	}
}
