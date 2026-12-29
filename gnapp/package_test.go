package gnapp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/testapp"
)

func TestPackageEnvelope(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	m := Manifest{ID: "app-one", Name: "应用", Summary: "功能", Publisher: "local", Version: "1.2.3", Permissions: []string{"list", "read"}}
	if m.Validate() != nil {
		t.Fatal("manifest rejected")
	}
	if _, e = Pack(m, []byte("#!/usr/bin/sh\n"), key); !errors.Is(e, ErrPlatform) {
		t.Fatal(e)
	}
	if Fingerprint(base64.StdEncoding.EncodeToString(pub)) != Hash(pub) || Fingerprint("not-pub") != "" {
		t.Fatal("fingerprint")
	}
	for _, id := range []string{"gn-admin", "a-", "../root", "ROOT", "a.service", "-flag", "ab/123", "ab_34"} {
		x := m
		x.ID = id
		if x.Validate() == nil {
			t.Fatalf("invalid %s", id)
		}
	}
	for _, perms := range [][]string{{"mount"}, {"read"}, {"list", "list"}, {"read", "write"}, {"list", "read", "create", "delete"}} {
		x := m
		x.Permissions = perms
		if x.Validate() == nil {
			t.Fatal(perms)
		}
	}
	if !Newer("2.0.0", "1.22.15") || Newer("1.01.1", "1.0.0") || Newer("1.0.0", "1.0.0") || Newer("1.9.0", "1.10.0") {
		t.Fatal("numeric comparison")
	}
	b, e := os.ReadFile(testapp.Wordcount(t))
	if e != nil {
		t.Fatal(e)
	}
	if e := Executable(b); e != nil {
		t.Fatal(e)
	}
	data, e := Pack(m, b, key)
	if e != nil {
		t.Fatal(e)
	}
	v, program, e := Verify(data)
	if e != nil || v.ID != m.ID || !bytes.Equal(program, b) {
		t.Fatal(e)
	}
	for _, n := range []int{0, len(Magic) + 3, 16, 184, len(data) / 2, len(data) - 1} {
		data[n] ^= 1
		if _, _, e = Verify(data); e == nil {
			t.Fatal("accepted tampering", n)
		}
		data[n] ^= 1
	}
	if _, _, e := Verify(append(data, 0)); e == nil {
		t.Fatal("accepted trailing content")
	}
}
func TestBoundedService(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "a.sock")
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 3 {
			c, e := l.Accept()
			if e != nil {
				return
			}
			serveConn(c, func(r Request) Page {
				if r.Action == "long" {
					return Page{Summary: strings.Repeat("x", 4500)}
				}
				return Page{Title: r.Input, Rows: []Row{{Title: "hello"}}}
			})
		}
	}()
	for _, action := range []string{"ping", "open", "long"} {
		got, e := Call(context.Background(), socket, Request{App: "sample", User: "alice", Action: action, Input: "<text>"})
		if e != nil || action == "ping" && got.Title != "ready" || action == "open" && got.Title != "<text>" || action == "long" && got.Error == "" {
			t.Fatal(action, e, got)
		}
	}
	<-done
}
func FuzzVerify(f *testing.F) {
	f.Add([]byte(Magic))
	f.Add([]byte("not a package"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, p, e := Verify(b)
		if e == nil && (m.Validate() != nil || Hash(p) != m.SHA256) {
			t.Fatal("invalid callback")
		}
	})
}
