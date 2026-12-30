package web

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sftp"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func fileShare(t *testing.T) (*Server, *browser, string, string) {
	t.Helper()
	root := t.TempDir()
	vol := filepath.Join(root, "mnt")
	s, e := New(Config{Managed: true, Demo: true, Dir: root, Volumes: vol, Host: host.NewDemo(vol)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	b := makeBrowser(t, ts)
	b.csrf = parse(t, b.call(200, "POST", "/api/login", credential{Demo: true}))["csrf"].(string)
	raw := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), bytes.Repeat([]byte{31}, 32)...)
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(raw)
	hash, e := secure.KeyDigest(key)
	if e != nil {
		t.Fatal(e)
	}
	const api = "/api/sftp"
	for _, root := range []string{"/", "/ocean/../local"} {
		b.call(403, "POST", api, map[string]any{"action": "add", "publicKey": key, "label": "test", "root": root, "mode": "read", "days": 1})
	}
	grant := map[string]any{"action": "add", "publicKey": key, "label": "工作设备", "root": "/ocean/文档", "mode": "add", "days": 7}
	r := b.call(200, "POST", api, grant)
	if bytes.Contains(r, []byte(key)) || !bytes.Contains(r, []byte(secure.KeyFingerprint(hash))) || s.keyTicket(hash, time.Now()).Code != sftp.Denied {
		t.Fatal("credential disclosure or disabled service accepted key")
	}
	b.call(400, "POST", api, grant)
	if e := s.files.Move(demoUser, "/ocean/文档", "/ocean/old"); !errors.Is(e, vault.ErrPolicy) {
		t.Fatal("grant root movable", e)
	}
	b.call(200, "POST", api, map[string]string{"action": "enable"})
	return s, b, hash, s.store.Snapshot().Users[demoUser].SFTP[0].ID
}

func TestShareTicketReuseAndExpiry(t *testing.T) {
	s, b, hash, id := fileShare(t)
	now := time.Now()
	ticket := s.keyTicket(hash, now).Ticket
	if ticket == "" {
		t.Fatal("no ticket")
	}
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	if s.claimTicket(c, ticket, now.Add(time.Minute)) != nil {
		t.Fatal("accepted expired ticket")
	}
	ticket = s.keyTicket(hash, now).Ticket
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Go(func() {
			if s.claimTicket(c, ticket, now) != nil {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("ticket claimed more than once", winners.Load())
	}
	pending := s.keyTicket(hash, now).Ticket
	b.call(200, "POST", "/api/sftp", map[string]string{"action": "revoke", "id": id})
	d.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := d.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("revoked session was not closed")
	}
	if s.keyTicket(hash, now).Code != sftp.Denied || s.claimTicket(c, pending, now) != nil {
		t.Fatal("reused revoked grant")
	}
	if err := s.files.Move(demoUser, "/ocean/文档", "/ocean/old"); err != nil {
		t.Fatal(err)
	}
}

func TestAtomicRestrictedShare(t *testing.T) {
	s, b, hash, _ := fileShare(t)
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	f := s.claimTicket(c, s.keyTicket(hash, time.Now()).Ticket, time.Now())
	if f == nil {
		t.Fatal("session rejected")
	}
	defer f.abort()
	call := func(q sftp.Request, ok bool) sftp.Reply {
		t.Helper()
		r, e := f.call(t.Context(), q)
		if ok != (e == nil) {
			t.Fatalf("%s %q allowed=%t: %v", q.Op, q.Path, ok, e)
		}
		return r
	}
	for _, p := range []string{"../音乐", "/../local", "a/b/../../c", "x\x00", "a\\b", "bad\xff", strings.Repeat("x", 2049)} {
		call(sftp.Request{Op: "stat", Path: p}, false)
	}
	for _, op := range []string{"remove", "chmod", "rename", "symlink", "shell", "key"} {
		call(sftp.Request{Op: op, Path: "."}, false)
	}
	call(sftp.Request{Op: "realpath", Auth: hash}, false)
	call(sftp.Request{Op: "open", Path: "/使用说明.txt"}, true)
	call(sftp.Request{Op: "create", Path: "/使用说明.txt"}, false)
	call(sftp.Request{Op: "mkdir", Path: "copies"}, true)
	create := func() string { return call(sftp.Request{Op: "create", Path: "copies/new"}, true).Handle }
	absent := func() {
		t.Helper()
		if _, e := s.files.Stat(demoUser, "/ocean/文档/copies/new"); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("partial publication", e)
		}
	}
	chunk := []byte("hello")
	for _, m := range []string{"gap", "abort", "large", "ok"} {
		id := create()
		call(sftp.Request{Op: "write", Handle: id, Data: chunk}, true)
		absent()
		switch m {
		case "gap":
			call(sftp.Request{Op: "write", Handle: id, Data: chunk, Offset: 9}, false)
		case "large":
			call(sftp.Request{Op: "write", Handle: id, Data: make([]byte, sftp.MaxData+1), Offset: 5}, false)
		case "abort":
			f.abort()
		case "ok":
			call(sftp.Request{Op: "write", Handle: id, Data: chunk, Offset: 5}, true)
		}
		call(sftp.Request{Op: "close", Handle: id}, m == "ok")
		if m != "ok" {
			absent()
		}
	}
	h := call(sftp.Request{Op: "open", Path: "copies/new"}, true).Handle
	if data := call(sftp.Request{Op: "read", Handle: h, Offset: 3, Count: 7}, true).Data; string(data) != "lohello" {
		t.Fatalf("wrong range %q", data)
	}
	w := call(sftp.Request{Op: "create", Path: "copies/incomplete"}, true).Handle
	call(sftp.Request{Op: "write", Handle: w, Data: chunk}, true)
	b.call(200, "POST", "/api/sftp", map[string]string{"action": "disable"})
	call(sftp.Request{Op: "read", Handle: h, Count: 1}, false)
	call(sftp.Request{Op: "close", Handle: w}, false)
	if err := f.finish(w, true); err == nil {
		t.Fatal("disabled share allowed publication")
	}
	if _, e := s.files.Stat(demoUser, "/ocean/文档/copies/incomplete"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("disabled share published file", e)
	}
}
