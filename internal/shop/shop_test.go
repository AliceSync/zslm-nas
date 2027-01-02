package shop

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/testapp"
)

func keypair(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return base64.StdEncoding.EncodeToString(p), k
}

type fixture struct {
	t               *testing.T
	m               *Manager
	status          Status
	raw             []byte
	manifest        app.Manifest
	publisher       Key
	signer          ed25519.PrivateKey
	actor, instance string
	fail            bool
}

func newFixture(t *testing.T) *fixture {
	bin := "notebook"
	if os.Getenv("ZSLM_LAB_GUEST") != "1" {
		bin = testapp.Notebook(t)
	}
	b, e := os.ReadFile(bin)
	if e != nil {
		t.Fatal(e)
	}
	key, k := keypair(t)
	disk := Location{Pool: "fixture", Registration: secure.Random(32)}
	f := &fixture{t: t, m: WithPlacement(t.TempDir(), &testPlacement{disk, disk, t.TempDir()}), raw: b, signer: k, publisher: Key{Role: "publisher", Name: "lab", Public: key}, actor: secure.Random(16), instance: secure.Random(16)}
	f.manifest = app.Manifest{ID: "lab-kit", Name: "Test", Version: "0.9.0", Publisher: "lab", Summary: "example", Minimum: "0.9.0", Schema: 1, Resources: app.Resources{ConfigKiB: 16, MemoryMiB: 128, CPUPercent: 50, Tasks: 20}}
	f.m.boot = "a"
	f.m.run = func(_ context.Context, _ string, _ Build, r app.Request) (app.Page, error) {
		if f.fail {
			return app.Page{}, ErrRuntime
		}
		if r.Action == "health" {
			return app.Page{Title: "ready"}, nil
		}
		return app.Page{Title: "ok", Text: string(r.Config)}, nil
	}
	f.must(Command{Op: "status"}, nil)
	return f
}
func (f *fixture) do(c Command, body []byte) (Result, error) {
	f.t.Helper()
	if c.Token == "" {
		c.Token = f.status.Token
	}
	if c.Owner == "" {
		c.Owner = f.actor
	}
	if c.Instance == "" {
		c.Instance = f.instance
	}
	if c.ID == "" && len(f.status.Packages) > 0 {
		c.ID = f.status.Packages[0].Manifest.ID
		c.Digest = f.status.Packages[0].Digest
	}
	var resp Result
	var e error
	if body == nil {
		resp, e = f.m.Do(f.t.Context(), c, nil)
	} else {
		resp, e = f.m.Do(f.t.Context(), c, bytes.NewReader(body))
	}
	if e == nil && resp.Status != nil {
		f.status = *resp.Status
	}
	return resp, e
}
func (f *fixture) must(c Command, body []byte) Result {
	f.t.Helper()
	resp, e := f.do(c, body)
	if e != nil {
		f.t.Fatal(c.Op, e)
	}
	return resp
}
func (f *fixture) failOp(c Command, body []byte) error {
	f.t.Helper()
	_, e := f.do(c, body)
	if e == nil {
		f.t.Fatal("unexpected success", c.Op)
	}
	return e
}
func (f *fixture) bundle() []byte {
	f.t.Helper()
	b, e := app.Pack(f.manifest, f.raw, f.signer)
	if e != nil {
		f.t.Fatal(e)
	}
	return b
}
func (f *fixture) prepare(b []byte) Command {
	f.t.Helper()
	a := f.must(Command{Op: "preview", ID: f.manifest.ID}, b).Review
	return Command{Op: "install", ID: a.Manifest.ID, Digest: a.Digest, Approval: a.Approval, Accept: true}
}
func TestStoreReviewAndRollback(t *testing.T) {
	f := newFixture(t)
	raw := f.bundle()
	f.failOp(Command{Op: "preview"}, raw)
	f.must(Command{Op: "trust", Key: f.publisher}, nil)
	raw[len(raw)-1] ^= 4
	f.failOp(Command{Op: "preview"}, raw)
	raw[len(raw)-1] ^= 4
	accept := f.prepare(raw)
	wrong := accept
	wrong.Owner = "other"
	f.failOp(wrong, nil)
	f.must(accept, nil)
	f.failOp(accept, nil)
	req := Command{Op: "run", Request: &app.Request{Action: "home"}}
	f.failOp(req, nil)
	f.must(Command{Op: "start"}, nil)
	ver := f.must(req, nil).Revision
	save := Command{Op: "save", Revision: ver, Config: []byte("mine")}
	f.must(save, nil)
	f.failOp(save, nil)
	if f.must(req, nil).Page.Text != "mine" {
		t.Fatal("missing instance data")
	}
	other := req
	other.Instance = secure.Random(16)
	if f.must(other, nil).Page.Text != "" {
		t.Fatal("cross-user disclosure")
	}
	f.failOp(Command{Op: "save", Revision: gnapp.Hash([]byte("mine")), Config: make([]byte, 16385)}, nil)
	f.manifest.Schema = 2
	f.manifest.Version = "0.9.1-rc.1"
	f.failOp(Command{Op: "preview", ID: f.manifest.ID}, f.bundle())
	f.manifest.Schema = 1
	newer := f.bundle()
	candidate := f.prepare(newer)
	f.failOp(candidate, nil)
	f.fail = true
	candidate.Candidate = true
	f.failOp(candidate, nil)
	f.fail = false
	f.must(Command{Op: "status"}, nil)
	if f.status.Packages[0].Digest != gnapp.Hash(raw) || f.must(req, nil).Page.Text != "mine" {
		t.Fatal("failed install damaged current version")
	}
	candidate = f.prepare(newer)
	candidate.Candidate = true
	f.must(candidate, nil)
	a := f.must(req, nil)
	if a.Page.Text != "mine" {
		t.Fatal("config copy")
	}
	f.must(Command{Op: "save", Revision: a.Revision, Config: []byte("changed")}, nil)
	f.failOp(Command{Op: "preview", ID: f.manifest.ID}, raw)
	f.must(Command{Op: "rollback", Accept: true}, nil)
	if f.must(req, nil).Page.Text != "mine" {
		t.Fatal("rollback ignored previous config")
	}
	f.m.boot = "b"
	f.failOp(req, nil)
	f.must(Command{Op: "auto", Auto: true}, nil)
	f.m.boot = "c"
	f.must(req, nil)
	f.must(Command{Op: "revoke", Digest: gnapp.Fingerprint(f.publisher.Public), ID: "trust"}, nil)
	f.failOp(req, nil)
	if string(f.must(Command{Op: "backup"}, nil).Config) != "mine" {
		t.Fatal("revocation should preserve backup access")
	}
	f.must(Command{Op: "uninstall"}, nil)
	f.failOp(Command{Op: "start"}, nil)
	f.must(Command{Op: "purge", Accept: true}, nil)
	if len(f.status.Packages) != 0 {
		t.Fatal("purge")
	}
}
func TestCatalogTrustFreshness(t *testing.T) {
	f := newFixture(t)
	pub, key := keypair(t)
	now := time.Now().UTC()
	f.m.now = func() time.Time { return now }
	f.must(Command{Op: "trust", Key: Key{Role: "catalog", Name: "registry", Public: pub}}, nil)
	src := Source{URL: ExampleSource, Key: pub}
	f.must(Command{Op: "source", Source: src}, nil)
	for _, x := range []string{"http://example.org/catalog.json", "https://host.example/../catalog.json", "https://127.0.0.1/catalog.json", "https://169.254.169.254/catalog.json", "https://user@example.org/catalog.json"} {
		src.URL = x
		if src.Valid() {
			t.Fatal(x)
		}
	}
	raw := f.bundle()
	mf, _, _ := app.Verify(raw)
	offer := app.Offer{Manifest: mf, Digest: gnapp.Hash(raw), Size: len(raw)}
	cat := app.Catalog{Serial: 5, Issued: now.Unix(), Expires: now.Unix() + 90, Items: []app.Offer{offer}}
	signed := func() []byte {
		b, e := app.SignCatalog(cat, key, now)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	data := signed()
	f.must(Command{Op: "sync"}, data)
	if _, e := f.status.Available(offer.Digest); e == nil {
		t.Fatal("catalog key alone allowed package")
	}
	f.must(Command{Op: "trust", Key: f.publisher}, nil)
	if _, e := f.status.Available(offer.Digest); e != nil {
		t.Fatal(e)
	}
	f.failOp(Command{Op: "preview", Digest: secure.Random(32)}, raw)
	r := f.must(Command{Op: "preview", Digest: offer.Digest}, raw).Review
	if !r.Online {
		t.Fatal("offline")
	}
	cat.Serial--
	f.failOp(Command{Op: "sync"}, signed())
	cat.Serial++
	cat.Items[0].Notes = "replacement"
	f.failOp(Command{Op: "sync"}, signed())
	cat.Serial++
	cat.Items = nil
	cat.RevokedPackages = []string{offer.Digest}
	f.must(Command{Op: "sync"}, signed())
	if !slices.Contains(f.status.RevokedPackages, offer.Digest) || !errors.Is(f.failOp(Command{Op: "preview"}, raw), ErrTrust) {
		t.Fatal("revocation lost")
	}
	now = now.Add(2 * time.Minute)
	f.failOp(Command{Op: "sync"}, data)
	f.must(Command{Op: "status"}, nil)
	if !f.status.Expired {
		t.Fatal("expired cached directory still installable")
	}
}

// Only run with a locally built, pinned fixture inside the isolated guest.
func TestSandboxInDebian(t *testing.T) {
	if os.Getenv("ZSLM_LAB_GUEST") != "1" {
		t.Skip("disposable Debian guest only")
	}
	b, err := os.ReadFile("/sys/class/block/nvme0n1/device/serial")
	if err != nil || strings.TrimSpace(string(b)) != "ZSLMNAS-QEMU-01" || os.Geteuid() != 0 {
		t.Fatal("wrong guest")
	}
	f := newFixture(t)
	f.m.run = isolated
	f.raw, err = os.ReadFile(filepath.Join(".", "notebook"))
	if err != nil || gnapp.Hash(f.raw) != os.Getenv("ZSLM_LAB_PROGRAM") {
		t.Fatal("wrong fixture")
	}
	f.must(Command{Op: "trust", Key: f.publisher}, nil)
	f.must(f.prepare(f.bundle()), nil)
	f.must(Command{Op: "start"}, nil)
	r := f.must(Command{Op: "run", Request: &app.Request{Action: "save", Input: "local test"}}, nil)
	if !r.Page.Save || string(r.Page.Config) != "local test" {
		t.Fatal("missing page")
	}
}
