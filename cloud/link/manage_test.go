package link

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func newCredentials() Credentials {
	return Credentials{ID: "cn_" + secure.Random(16), Token: secure.Random(8) + "." + secure.Random(32), Server: "link.test", Pin: strings.Repeat("A", 64)}
}

func TestPinWindows(t *testing.T) {
	base := newCredentials()
	base.Next = strings.Repeat("B", 64)
	base.Switch = 10
	base.Until = 20
	c, e := base.Normalized()
	if e != nil || c.Server != "link.test:443" {
		t.Fatal(e)
	}
	for _, v := range []struct {
		now       int64
		old, next bool
	}{{9, true, false}, {10, true, true}, {19, true, true}, {20, false, true}, {21, false, true}} {
		if c.trusted(c.Pin, v.now) != v.old || c.trusted(c.Next, v.now) != v.next || c.trusted(strings.Repeat("F", 64), v.now) {
			t.Fatal("trust window", v.now)
		}
	}
	for _, change := range []func(*Credentials){
		func(v *Credentials) { v.Pin = "" },
		func(v *Credentials) { v.Next = v.Pin },
		func(v *Credentials) { v.Next = "" },
		func(v *Credentials) { v.Until = v.Switch - 1 },
		func(v *Credentials) { v.Token = "incorrect" },
		func(v *Credentials) { v.Server = "https://example.test/path" },
	} {
		bad := base
		change(&bad)
		if _, err := bad.Normalized(); err == nil {
			t.Fatal("invalid credentials")
		}
	}
}

func TestDeviceVaultAndStandby(t *testing.T) {
	dir := t.TempDir()
	sock := Socket{Path: filepath.Join(dir, "unused.sock"), UID: os.Geteuid()}
	m, e := newManager(t.Context(), dir, sock)
	if e != nil {
		t.Fatal(e)
	}
	defer m.stop()
	id := m.snapshot().DeviceKey
	c := newCredentials()
	if e = m.apply(Command{"bind", c}); e != nil {
		t.Fatal(e)
	}
	if e = m.apply(Command{"stop", Credentials{}}); e != nil {
		t.Fatal(e)
	}
	bad := c
	bad.Server = "other.test"
	bad.Token = ""
	if e = m.apply(Command{"bind", bad}); e == nil {
		t.Fatal("credential forwarded to another host")
	}
	backup := newCredentials()
	if e = m.apply(Command{"stage", backup}); e != nil {
		t.Fatal(e)
	}
	status, _ := json.Marshal(m.snapshot())
	encrypted, e := os.ReadFile(m.path)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{c.Token[17:], backup.Token[17:], string(m.cfg.Key)} {
		if bytes.Contains(status, []byte(secret)) || bytes.Contains(encrypted, []byte(secret)) {
			t.Fatal("credential exposed")
		}
	}
	if m.snapshot().Enabled || m.snapshot().Standby != backup.Token[:16] || m.snapshot().TokenID != c.Token[:16] {
		t.Fatal("stage changed active state")
	}
	r, e := newManager(t.Context(), dir, sock)
	if e != nil || r.snapshot().DeviceKey != id || r.cfg.Token != c.Token || r.cfg.Staged != backup.Token {
		t.Fatal("saved state not recovered")
	}
	defer r.stop()
	if e = r.apply(Command{Action: "switch"}); e != nil {
		t.Fatal(e)
	}
	if e = r.apply(Command{Action: "stop"}); e != nil || r.cfg.Staged != "" || r.cfg.Token != backup.Token {
		t.Fatal("switch")
	}
	if e = r.apply(Command{Action: "forget"}); e != nil || r.cfg.ID != "" || r.snapshot().DeviceKey == id || r.cfg.Token != "" {
		t.Fatal("forget kept identity")
	}
	encrypted[len(encrypted)-1] ^= 1
	if e = os.WriteFile(r.path, encrypted, 0600); e != nil {
		t.Fatal(e)
	}
	if bad, e := newManager(t.Context(), dir, sock); e == nil {
		bad.stop()
		t.Fatal("tampered state accepted")
	}
	if e = os.Remove(filepath.Join(dir, "device.key")); e != nil {
		t.Fatal(e)
	}
	if bad, e := newManager(t.Context(), dir, sock); e == nil {
		bad.stop()
		t.Fatal("lost key accepted")
	}
}

func TestLocalFrameLimit(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(time.Second))
	go func() { b.Write([]byte{0xff, 0xff, 0xff, 0xff}) }()
	if _, err := ReadMessage(a); err == nil {
		t.Fatal("accepted oversized local message")
	}
}
