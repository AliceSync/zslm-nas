package market

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/AliceSync/go-nas/gnapp"
)

func TestTrustImportRollbackAndTamper(t *testing.T) {
	body, e := os.ReadFile("/proc/self/exe")
	if e != nil {
		t.Fatal(e)
	}
	if gnapp.Executable(body) != nil {
		t.Skip("requires a static test binary")
	}
	ctx := context.Background()
	m := New(t.TempDir()+"/market", false)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	pub2, key2, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(k ed25519.PrivateKey, version, title string) []byte {
		b, e := gnapp.Pack(gnapp.Manifest{ID: "example", Version: version, Name: title, Publisher: "lab", Summary: "test"}, body, k)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	load := func(k ed25519.PublicKey, action string) error {
		enc := base64.StdEncoding.EncodeToString(k)
		verb := strings.ToUpper(action) + " "
		_, e := m.Do(ctx, Request{Action: action, Key: enc, Confirm: verb + gnapp.Fingerprint(enc)})
		return e
	}
	add := func(b []byte, ok bool) {
		_, e := m.Import(bytes.NewReader(b), gnapp.Hash(b))
		if (e == nil) != ok {
			t.Fatal("import", e, ok)
		}
	}
	one := sign(key, "1.0.0", "v1")
	two := sign(key, "1.0.1", "v2")
	add(one, false)
	if e = load(pub, "trust"); e != nil {
		t.Fatal(e)
	}
	if e = load(pub2, "trust"); e != nil {
		t.Fatal(e)
	}
	add(one, true)
	if _, e = m.Import(bytes.NewReader(two), gnapp.Hash(one)); e == nil {
		t.Fatal("changed between preview and import")
	}
	install := Request{Action: "install", ID: "example", Digest: gnapp.Hash(one), Confirm: "INSTALL example"}
	if _, e = m.Do(ctx, install); e != nil {
		t.Fatal(e)
	}
	if load(pub, "untrust") == nil {
		t.Fatal("untrusted installed owner")
	}
	// Seed a running instance without invoking systemd on the build host.
	st, err := m.read()
	if err != nil {
		t.Fatal(err)
	}
	p := st.Installed["example"]
	p.Enabled = true
	st.Installed["example"] = p
	if e := m.save(st); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Do(ctx, Request{Action: "suspend", Key: p.Key, Confirm: "SUSPEND"}); e == nil {
		t.Fatal("missing fingerprint")
	}
	if e = load(pub, "suspend"); e != nil {
		t.Fatal(e)
	}
	m = New(m.dir, false)
	if e = load(pub, "suspend"); e != nil {
		t.Fatal("retry", e)
	}
	if e = load(pub, "trust"); !errors.Is(e, errSuspended) {
		t.Fatal("trust bypass", e)
	}
	st, err = m.read()
	if err != nil || !st.suspended(p.Key) || st.Installed["example"].Enabled || st.suspended(base64.StdEncoding.EncodeToString(pub2)) {
		t.Fatal("isolated flags", err)
	}
	if _, e = m.Do(ctx, Request{Action: "start", ID: p.ID, Digest: p.Digest}); !errors.Is(e, errSuspended) {
		t.Fatal("start bypass", e)
	}
	if _, e = m.Do(ctx, install); !errors.Is(e, errSuspended) {
		t.Fatal("installation bypass", e)
	}
	if _, e = m.Do(ctx, Request{Action: "call", ID: p.ID, Digest: p.Digest, Generation: "trial"}); !errors.Is(e, errBlocked) {
		t.Fatal("execution bypass", e)
	}
	add(two, false)
	if e = load(pub, "restore"); e != nil {
		t.Fatal("restore", e)
	}
	st, err = m.read()
	if err != nil || st.suspended(p.Key) || st.Installed[p.ID].Enabled {
		t.Fatal("restored without consent", err)
	}
	add(sign(key, "1.0.0", "changed"), false)
	add(sign(key2, "9.0.0", "impersonated"), false)
	add(two, true)
	if _, e = m.Do(ctx, install); e == nil {
		t.Fatal("catalog race")
	}
	if _, e = m.Do(ctx, Request{Action: "uninstall", ID: "example", Digest: gnapp.Hash(one), Confirm: "REMOVE example"}); e != nil {
		t.Fatal(e)
	}
	if e = load(pub, "untrust"); e != nil {
		t.Fatal(e)
	}
	if e = load(pub, "trust"); e != nil {
		t.Fatal(e)
	}
	add(one, false)
	add(two, true)
	if e = os.WriteFile(m.path("objects", gnapp.Hash(two)), one, 0600); e != nil {
		t.Fatal(e)
	}
	install.Digest = gnapp.Hash(two)
	if _, e = m.Do(ctx, install); e == nil {
		t.Fatal("accepted tampered stored program")
	}
}
func TestBuiltinStateAndServiceLimits(t *testing.T) {
	dir := t.TempDir() + "/market"
	m := New(dir, true)
	req := func(r Request, ok bool) Reply {
		t.Helper()
		v, e := m.Do(context.Background(), r)
		if (e == nil) != ok {
			t.Fatal(r.Action, e)
		}
		return v
	}
	info := req(Request{Action: "list"}, true)
	var p Package
	for _, a := range info.Apps {
		if a.ID == "gn-notes" {
			p = a.Package
		}
	}
	req(Request{Action: "install", ID: p.ID, Digest: p.Digest, Confirm: "INSTALL " + p.ID}, true)
	r := Request{Action: "call", ID: p.ID, Digest: p.Digest, Generation: "abc", Call: &gnapp.Request{App: p.ID, Action: "add", Input: "hello", User: "alice"}}
	req(r, false)
	req(Request{Action: "start", ID: p.ID, Digest: p.Digest}, true)
	if len(req(r, true).Page.Rows) != 1 {
		t.Fatal("note not saved")
	}
	r.Call.Action = "open"
	r.Call.User = "bob"
	if len(req(r, true).Page.Rows) != 0 {
		t.Fatal("cross-user state")
	}
	m = New(dir, true)
	r.Call.User = "alice"
	if len(req(r, true).Page.Rows) != 1 {
		t.Fatal("state lost at restart")
	}
	r.Call.Selected = "private.txt"
	req(r, false)
	r.Call.Selected = ""
	r.Call.Data = []byte("injection")
	req(r, false)
	r.Call.Data = nil
	req(Request{Action: "stop", ID: p.ID, Digest: p.Digest}, true)
	req(r, false)
}
