package console

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestConsoleBoundToSessionAndStream(t *testing.T) {
	var h Hub
	c, remote := net.Pipe()
	defer remote.Close()
	remote.SetDeadline(time.Now().Add(4 * time.Second))
	key, e := h.Add("owner", c)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close("owner", key)
	if e = h.Send("stranger", key, []byte("x"), 0, 0); !errors.Is(e, os.ErrPermission) {
		t.Fatal("sent to another session")
	}
	h.Close("stranger", key)
	for _, p := range [][]byte{nil, make([]byte, 65537)} {
		if e = h.Send("owner", key, p, 0, 0); e == nil {
			t.Fatal("invalid size")
		}
	}
	if e = h.Send("owner", key, nil, 80, 24); e != nil {
		t.Fatal(e)
	}
	if e = h.Read(context.Background(), "stranger", key, httptest.NewRecorder()); !errors.Is(e, os.ErrPermission) {
		t.Fatal(e)
	}
	end := make(chan error, 1)
	reply := httptest.NewRecorder()
	go func() { end <- h.Read(context.Background(), "owner", key, reply) }()
	if _, e = remote.Write([]byte("rfb\n")); e != nil {
		t.Fatal(e)
	}
	request := make(chan error, 1)
	go func() { request <- h.Send("owner", key, []byte("AB"), 0, 0) }()
	b := make([]byte, 2)
	if _, e = io.ReadFull(remote, b); e != nil || string(b) != "AB" {
		t.Fatal(b, e)
	}
	if e = <-request; e != nil {
		t.Fatal(e)
	}
	remote.Close()
	select {
	case e = <-end:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not close")
	}
	if e != nil || reply.Body.String() != "rfb\n" || !reply.Flushed {
		t.Fatal(reply.Body, e)
	}
	if _, e = h.get("owner", key, false); e == nil {
		t.Fatal("stale connection")
	}
}

func TestConsoleCancellationAndLimit(t *testing.T) {
	var h Hub
	ids := []string{}
	defer h.Sweep(func(string) bool { return false })
	for i := 0; i < 13; i++ {
		c, remote := net.Pipe()
		defer remote.Close()
		key, e := h.Add("owner", c)
		if i == 12 {
			if e == nil {
				t.Fatal("unlimited slots")
			}
			remote.SetReadDeadline(time.Now().Add(time.Second))
			if _, e = remote.Read(make([]byte, 1)); e != io.EOF {
				t.Fatal("extra socket leaked", e)
			}
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		ids = append(ids, key)
	}
	h.items[ids[0]].created = time.Now().Add(-time.Minute)
	h.items[ids[1]].connected = true
	h.items[ids[1]].last = time.Now().Add(-16 * time.Minute)
	h.items[ids[2]].created = time.Now().Add(-5 * time.Hour)
	h.items[ids[2]].connected = true
	h.Sweep(func(string) bool { return true })
	if len(h.items) != 9 {
		t.Fatal("expiry", len(h.items))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	end := make(chan error, 1)
	go func() { end <- h.Read(ctx, "owner", ids[3], httptest.NewRecorder()) }()
	select {
	case e := <-end:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not close socket")
	}
}

type shortTerm struct {
	bytes.Buffer
	closed bool
}

func (s *shortTerm) Close() error                { s.closed = true; return nil }
func (s *shortTerm) Write(b []byte) (int, error) { return 1, nil }
func TestPartialWritesCloseStream(t *testing.T) {
	var h Hub
	c := new(shortTerm)
	id, e := h.Add("owner", c)
	if e != nil {
		t.Fatal(e)
	}
	if e = h.Send("owner", id, []byte("test"), 0, 0); !errors.Is(e, io.ErrShortWrite) || !c.closed {
		t.Fatal(e, c.closed)
	}
}

func TestDemoNeverRunsCommands(t *testing.T) {
	c := Demo()
	defer c.Close()
	input := "whoami\rls\rhelp\rdate\rclear\runknown\rfoo\x03x\x7f\rexit\r"
	result := make(chan string, 1)
	go func() { b, _ := io.ReadAll(c); result <- string(b) }()
	go func() {
		for _, r := range input {
			if _, e := fmt.Fprint(c, string(r)); e != nil {
				return
			}
		}
	}()
	select {
	case v := <-result:
		for _, fragment := range []string{"演示终端", "guest\r\n", "local/  ocean/", "演示模式不执行系统命令", "^C", "\x1b[2J"} {
			if !strings.Contains(v, fragment) {
				t.Fatal("missing", fragment, v)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("demo did not close")
	}
}
