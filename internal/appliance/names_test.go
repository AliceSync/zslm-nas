package appliance

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoginIsUnmodifiedAndReservedNamesAreRejected(t *testing.T) {
	for _, name := range []string{"alice", "h-2_9", strings.Repeat("a", 31)} {
		if Login(name) != name {
			t.Fatalf("renamed %q", name)
		}
	}
	for _, name := range []string{"root", "sync", "user", "mysql", "www-data", "nobody", "sshd", "libvirt-foo", "systemd-new", "docker", "samba", "shadow", "zslm-nas", "ABC", "1root", "../rin", strings.Repeat("a", 32)} {
		if Login(name) != "" {
			t.Errorf("allowed %q", name)
		}
	}
}

func TestPreflightRejectsNameCollisionsAndRechecksActivation(t *testing.T) {
	for _, bad := range []string{"passwd", "group", "home", "timeout", "identity", "key"} {
		t.Run(bad, func(t *testing.T) {
			m := harness(t)
			if err := m.preflight(t.Context(), "rin", false); err != nil {
				t.Fatal(err)
			}
			base := m.run
			m.run = func(ctx context.Context, dur time.Duration, in io.Reader, cmd string, args ...string) (string, error) {
				if cmd == getent {
					if bad == "timeout" {
						return "", context.DeadlineExceeded
					}
					if args[0] == bad {
						return "rin:x:1500:", nil
					}
				}
				if cmd == "/usr/sbin/useradd" || cmd == "/usr/sbin/chpasswd" || cmd == "/usr/sbin/usermod" {
					t.Fatal("attempted to overwrite existing user")
				}
				return base(ctx, dur, in, cmd, args...)
			}
			switch bad {
			case "home":
				if err := os.MkdirAll(m.path("/home/rin"), 0700); err != nil {
					t.Fatal(err)
				}
			case "identity":
				if err := os.WriteFile(m.idFile("rin"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "key":
				if err := publicFile(m.path("/etc/zslm-nas/keys/rin"), []byte("foreign")); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.preflight(t.Context(), "rin", false); err == nil {
				t.Fatal("claimed a reserved name")
			}
			if err := m.identity(t.Context(), Request{Action: "activate", User: "rin", Secret: "valid password"}); err == nil {
				t.Fatal("activated after conflict")
			}
		})
	}
}

func TestGetentStatus(t *testing.T) {
	if _, e := os.Stat(getent); e != nil {
		t.Skip(e)
	}
	if _, e := execute(t.Context(), time.Second*4, nil, getent, "passwd", "root"); e != nil {
		t.Fatal(e)
	}
	if _, e := execute(t.Context(), time.Second*4, nil, getent, "passwd", "zslm-tests-absent-user-7ad2a"); !errors.Is(e, errNoEntry) {
		t.Fatal(e)
	}
}
