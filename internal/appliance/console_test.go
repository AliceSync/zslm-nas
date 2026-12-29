package appliance

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoopbackKeyRestrictions(t *testing.T) {
	m := harness(t)
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), []byte(strings.Repeat("b", 32))...))
	req := Request{User: "rin", Action: "console-key", Key: key}
	if err := m.identity(t.Context(), req); err == nil {
		t.Fatal("unactivated key accepted")
	}
	if err := m.identity(t.Context(), Request{User: "rin", Secret: "12345678", Action: "activate", Key: key}); err != nil {
		t.Fatal(err)
	}
	if err := m.identity(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	path := m.consoleFile("gna-rin")
	b, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(b), `from="127.0.0.1",restrict,pty,expiry-time="`) || len(activeKeys(string(b), time.Now())) != 1 || len(activeKeys(string(b), time.Now().Add(31*time.Second))) != 0 {
		t.Fatal(string(b), err)
	}
	if err := m.identity(t.Context(), Request{User: "rin", Action: "suspend"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("key survived revoke")
	}
	if err := m.identity(t.Context(), Request{User: "rin", Action: "sync", Secret: "abcdefgh"}); err != nil {
		t.Fatal(err)
	}
	if id, err := m.lookup("rin"); err != nil || id.Key != key || !id.Enabled || m.stdin != "gna-rin:abcdefgh\n" {
		t.Fatal(id, err)
	}
}
