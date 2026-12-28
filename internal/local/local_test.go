package local

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIdentityComesFromConnectedPeer(t *testing.T) {
	if UID(httptest.NewRequest("GET", "http://local", nil)) != -1 {
		t.Fatal("missing identity treated as a user")
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ctx := peer(context.Background(), left)
	if UID(httptest.NewRequest("GET", "http://local", nil).WithContext(ctx)) != -1 {
		t.Fatal("non-unix credential")
	}
	path := filepath.Join(t.TempDir(), "control")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			http.Redirect(w, r, "http://host.invalid/", 302)
			return
		}
		fmt.Fprint(w, UID(r))
	})
	server, l, e := Listen(path, os.Getgid(), 0600, handler)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	defer func() {
		server.Close()
		if e := <-done; e != http.ErrServerClosed {
			t.Error(e)
		}
	}()
	mode, e := os.Lstat(path)
	if e != nil || mode.Mode().Perm() != 0600 {
		t.Fatal("mode", mode, e)
	}
	if _, second, e := Listen(path, -1, 0600, handler); e == nil {
		second.Close()
		t.Fatal("active socket was replaced")
	}
	client := Client(path)
	client.Timeout = 2 * time.Second
	defer client.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "http://local/", nil)
	req.Header.Set("X-UID", "-2")
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(b) != fmt.Sprint(os.Getuid()) {
		t.Fatal("uid", string(b), e)
	}
	res, e = client.Get("http://local/other")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 302 {
		t.Fatal("followed a redirect")
	}
}
func TestOnlyDeadSocketsAreReclaimed(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "kept")
	link := filepath.Join(dir, "link")
	if e := os.WriteFile(file, []byte("safe"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(file, link); e != nil {
		t.Fatal(e)
	}
	for _, f := range []string{file, link, dir} {
		if _, l, e := Listen(f, -1, 0600, http.NotFoundHandler()); e == nil {
			l.Close()
			t.Fatal("unexpected replacement", f)
		}
	}
	data, e := os.ReadFile(link)
	if e != nil || string(data) != "safe" {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "previous")
	dead, e := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	dead.SetUnlinkOnClose(false)
	dead.Close()
	_, l, e := Listen(p, -1, 0600, http.NotFoundHandler())
	if e != nil {
		t.Fatal(e)
	}
	l.Close()
}
