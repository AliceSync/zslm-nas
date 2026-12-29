package console

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPinAndPTY(t *testing.T) {
	dir := t.TempDir()
	if _, e := hostKeys(dir); e == nil {
		t.Error("accepted missing keys")
	}
	if e := os.WriteFile(filepath.Join(dir, "ssh_host_ed25519_key.pub"), []byte("ssh-ed25519 dGVzdA== comment\n"), 0600); e != nil {
		t.Fatal(e)
	}
	key, e := hostKeys(dir)
	if e != nil || key != "127.0.0.1 ssh-ed25519 dGVzdA==\n" {
		t.Fatal(key, e)
	}
	args := sshArgs("tester", "/pin", "/key")
	for _, v := range []string{"-tt", "EscapeChar=none", "StrictHostKeyChecking=yes", "ClearAllForwardings=yes", "IdentityAgent=none", "BatchMode=yes", "IdentitiesOnly=yes", "PasswordAuthentication=no", "/key", "127.0.0.1"} {
		if !slices.Contains(args, v) {
			t.Fatal(v)
		}
	}
	master, slave, e := pty()
	if e != nil {
		t.Fatal(e)
	}
	defer master.Close()
	defer slave.Close()
	tty := &term{File: master}
	if e = tty.Resize(100, 32); e != nil {
		t.Fatal(e)
	}
	if e = tty.Resize(-1, 12); e == nil {
		t.Fatal("invalid size")
	}
	if _, e = master.Write([]byte("hello\n")); e != nil {
		t.Fatal(e)
	}
	line, e := bufio.NewReader(slave).ReadString('\n')
	if e != nil || line != "hello\n" {
		t.Fatal(line, e)
	}
	if _, e = SSH(t.Context(), "root", 100, 24, nil); e == nil {
		t.Fatal("root login")
	}
}
func TestSessionOwner(t *testing.T) {
	var h Hub
	a, b := net.Pipe()
	defer b.Close()
	id, e := h.Add("one", a)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = h.get("other", id, true); e == nil {
		t.Fatal("session theft")
	}
	if _, e = h.get("one", id, true); e != nil {
		t.Fatal(e)
	}
	if _, e = h.get("one", id, true); e == nil {
		t.Fatal("second reader")
	}
	h.Sweep(func(string) bool { return false })
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = b.Read(make([]byte, 1)); e == nil {
		t.Fatal("connection survived logout")
	}
}

func TestLocalLogin(t *testing.T) {
	users := []byte("root:x:0:0::/:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:59999:1001::/home/bob:/bin/sh\ndefault:x:1002:1002::/:/bin/false\nservice:x:900:100::/:/bin/sh\ndaemon:x:1003:1003::/:/usr/sbin/nologin\nlibvirt-qemu:x:64055:100::/:/bin/bash\nmanaged:x:1234:1234::/:/tmp/other\nupper:x:60000:101::/:/bin/sh\n")
	shells := []byte("# shell list\n/bin/bash\n/bin/sh\n/usr/sbin/nologin\n/bin/false\n")
	for _, name := range []string{"alice", "bob", "root", "service", "daemon", "libvirt-qemu", "default", "managed", "upper", "absent", "-F", "alice\n"} {
		got := localLogin(name, users, shells, 1010)
		if got != (name == "alice" || name == "bob") {
			t.Errorf("unexpected result for %q: %v", name, got)
		}
	}
	if localLogin("alice", users, shells, 1000) || localLogin("bob", users, nil, 99) {
		t.Error("allowed self or missing login shells")
	}
}
