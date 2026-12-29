package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestBackupRestoresNoPermissions(t *testing.T) {
	dir := privateDir(t)
	db, err := Open(dir, "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pair := alter(t, db, Change{Action: "create", Name: "vault"})
	expired := alter(t, db, Change{Action: "create", Name: "removed", Address: "192.0.2.31"})
	alter(t, db, Change{Action: "delete", ID: expired.ID})
	key := protocol.KeyID(certificate(t, true).Leaf)
	if _, code := db.claim(&transport{}, pair.ID, pair.Token, key); code != 202 {
		t.Fatal(code)
	}
	alter(t, db, Change{Action: "approve", ID: pair.ID, Key: key})
	db.db.Admin = account{Name: "sensitive-admin", OTP: secure.NewSecret()}
	var dump bytes.Buffer
	if err = db.Backup(&dump); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{pair.Token, pair.Token[:16], key, db.db.Admin.Name, db.db.Admin.OTP, db.db.Devices[pair.ID].Tokens[0].Verify} {
		if strings.Contains(dump.String(), secret) {
			t.Fatal("backup contains credentials")
		}
	}
	if err := db.RestoreBackup(bytes.NewReader(dump.Bytes())); err == nil {
		t.Fatal("restored on top of active database")
	}
	target, err := Open(privateDir(t), "nas.test", "8443")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := target.RestoreBackup(strings.NewReader(strings.ReplaceAll(dump.String(), "nas.test", "foreign.test"))); err == nil {
		t.Fatal("changed zone")
	}
	if err := target.RestoreBackup(&dump); err != nil {
		t.Fatal(err)
	}
	got := target.db.Devices[pair.ID]
	if !got.Disabled || got.Bound != "" || got.Current != "" || len(got.Tokens) != 0 || got.Name != "vault" || got.Access != db.db.Devices[pair.ID].Access {
		t.Fatal("unexpected restored device")
	}
	if _, code := target.claim(&transport{}, pair.ID, pair.Token, key); code != 403 {
		t.Fatal("restored credential")
	}
	if _, err := target.change("local", Change{Action: "create", Name: "recycled", Address: "192.0.2.31"}); err == nil {
		t.Fatal("reused retired route")
	}
	if err = db.Reset(); err != nil || db.db.Admin.Name != "" || len(db.db.Devices[pair.ID].Tokens) != 0 || !db.db.Devices[pair.ID].Disabled {
		t.Fatal("incomplete reset", err)
	}
}

func TestCrashDuringCutoverRevokesOnlyAffectedDevice(t *testing.T) {
	dir := privateDir(t)
	s, err := Open(dir, "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	one := alter(t, s, Change{Action: "create", Name: "one"})
	two := alter(t, s, Change{Action: "create", Name: "two"})
	s.Close()
	path := s.path + ".changing"
	if err = secure.CreateOnce(path, []byte(one.ID)); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	oneState, twoState := s.db.Devices[one.ID], s.db.Devices[two.ID]
	if !oneState.Disabled || oneState.Current != "" || len(oneState.Tokens) != 0 || twoState.Current != two.Token[:16] || twoState.Disabled {
		t.Fatal("incorrect crash recovery")
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("intent was not cleared")
	}
	s.Close()
	if err = os.Remove(filepath.Join(dir, "token.mac")); err != nil {
		t.Fatal(err)
	}
	if next, err := Open(dir, "nas.test", "443"); err == nil {
		next.Close()
		t.Fatal("regenerated key without an operator")
	}
}

func TestOngoingVisitorRevoked(t *testing.T) {
	r := start(t)
	d, opts, inner := join(t, r, "active")
	online(t, opts)
	addr := strings.TrimPrefix(d.URL, "https://")
	host, _, _ := net.SplitHostPort(addr)
	roots := x509.NewCertPool()
	roots.AddCert(inner.Leaf)
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", r.public.Addr().String(), &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /wait HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
	rd := bufio.NewReader(c)
	response, err := http.ReadResponse(rd, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil || string(data) != "active" {
		t.Fatal("visitor reply", err)
	}
	response.Body.Close()
	s := r.app.store
	s.mu.Lock()
	n := len(s.online[d.ID].clients)
	s.mu.Unlock()
	if n != 1 {
		t.Fatal("ongoing connection was not held")
	}
	alter(t, s, Change{Action: "revoke", ID: d.ID, Token: d.Token[:16]})
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := rd.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("open connection survived revocation", err)
	}
}

func TestPacingCancellationAndExpiry(t *testing.T) {
	s, err := Open(privateDir(t), "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := alter(t, s, Change{Action: "create", Name: "timer"})
	key := protocol.KeyID(certificate(t, true).Leaf)
	if _, code := s.claim(&transport{}, d.ID, d.Token, key); code != 202 {
		t.Fatal(code)
	}
	alter(t, s, Change{Action: "approve", ID: d.ID, Key: key})
	if _, code := s.claim(&transport{until: time.Now().Unix() - 1}, d.ID, d.Token, key); code != 403 {
		t.Fatal("accepted expired link")
	}
	c, peer := net.Pipe()
	defer peer.Close()
	l, code := s.claim(&transport{until: time.Now().Unix() + 1, raw: c}, d.ID, d.Token, key)
	if code != 200 {
		t.Fatal(code)
	}
	select {
	case <-l.ctx.Done():
	case <-time.After(2200 * time.Millisecond):
		t.Fatal("expiry did not disconnect tunnel")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	count := &atomic.Uint64{}
	blocked := &link{ctx: t.Context(), device: Device{Rate: 1}, next: time.Now().Add(time.Minute)}
	done := make(chan error, 1)
	go func() { _, err := (pacedWriter{ctx, blocked, io.Discard, nil, count}).Write([]byte("x")); done <- err }()
	cancel()
	select {
	case err := <-done:
		if err == nil || count.Load() > 0 {
			t.Fatal("paced writer still delivered")
		}
	case <-time.After(time.Second):
		t.Fatal("rate-limited channel could not be interrupted")
	}
}

func TestStoreDamageAndUnsafeRestore(t *testing.T) {
	for _, tc := range []string{"pair missing", "wrong key", "unsafe permissions", "missing marker", "overlapping addresses", "repeated retired", "only password", "invalid network"} {
		t.Run(tc, func(t *testing.T) {
			dir := privateDir(t)
			s, err := Open(dir, "nas.test", "443")
			if err != nil {
				t.Fatal(err)
			}
			p := alter(t, s, Change{Action: "create", Name: "file server", Address: "192.0.2.44"})
			s.Close()
			key := filepath.Join(dir, "token.mac")
			switch tc {
			case "pair missing":
				if err = os.Remove(s.path); err == nil {
					err = os.Remove(key)
				}
			case "wrong key":
				err = secure.Replace(key, bytes.Repeat([]byte{1}, 32))
			case "unsafe permissions":
				err = os.Chmod(s.path, 0644)
			case "missing marker":
				err = os.Remove(filepath.Join(dir, "server.initialized"))
			default:
				switch tc {
				case "overlapping addresses":
					s.db.Retired = []string{s.db.Devices[p.ID].Address}
				case "repeated retired":
					s.db.Retired = []string{"192.0.2.55", "192.0.2.55"}
				case "only password":
					s.db.Admin.Hash.Salt = "unexpected"
				case "invalid network":
					s.db.Admin.Allow = []string{"not-a-network"}
				}
				err = secure.Save(s.path, &s.db)
			}
			if err != nil {
				t.Fatal(err)
			}
			if reopened, e := Open(dir, "nas.test", "443"); e == nil {
				reopened.Close()
				t.Fatal("unsafe database was reopened")
			}
		})
	}
}
func TestRestoreRejectsRetiredRoute(t *testing.T) {
	s, err := Open(privateDir(t), "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := alter(t, s, Change{Action: "create", Name: "active", Address: "192.0.2.9"})
	target, err := Open(privateDir(t), "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	for _, bad := range []string{"bad", s.db.Devices[p.ID].Access, "192.0.2.9"} {
		s.db.Retired = []string{bad}
		var b bytes.Buffer
		if err = s.Backup(&b); err != nil {
			t.Fatal(err)
		}
		if target.RestoreBackup(&b) == nil || len(target.db.Devices) != 0 {
			t.Fatal("retired address was restored")
		}
	}
}
