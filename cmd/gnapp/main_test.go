package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	v2 "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/testapp"
)

func TestPublisherManifest(t *testing.T) {
	valid := `{"id":"brave","name":"示例","publisher":"Local","summary":"small app","version":"1.0.1","permissions":["list"]}`
	m, e := loadManifest([]byte(valid))
	if e != nil || m.ID != "brave" || len(m.Permissions) != 1 {
		t.Fatal(m, e)
	}
	for _, bad := range []string{
		valid + "true", valid + valid,
		strings.Replace(valid, `"id"`, `"ID"`, 1),
		strings.Replace(valid, `["list"]`, "null", 1),
		strings.Replace(valid, "small", "\xff", 1),
		strings.Replace(valid, `"list"`, `"create","create"`, 1),
		strings.Replace(valid, `"id"`, `"id":"other","id"`, 1),
		strings.Replace(valid, `"id"`, `"permissions":[],"id"`, 1),
		strings.Replace(valid, `"id"`, `"key":"unexpected","id"`, 1),
		strings.Replace(valid, `"id"`, `"postinstall":"/bin/sh","id"`, 1),
	} {
		if _, e := loadManifest([]byte(bad)); e == nil {
			t.Errorf("accepted ambiguous manifest %q", bad)
		}
	}
}

func TestKeygenAndFileSafety(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "example.key")
	if e := run([]string{"keygen", "-out", key}); e != nil {
		t.Fatal(e)
	}
	before, e := read(key, ed25519.SeedSize, true)
	if e != nil || len(before) != ed25519.SeedSize {
		t.Fatal(e)
	}
	for _, args := range [][]string{{}, {"pack"}, {"inspect"}, {"inspect", "-key", key, key}, {"verify", key}, {"keygen", "-out", key}, {"pack", "-key", key}} {
		if run(args) == nil {
			t.Fatalf("accepted invalid arguments %v", args)
		}
	}
	after, e := os.ReadFile(key)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("secret changed")
	}
	if e = os.Chmod(key, 0640); e != nil {
		t.Fatal(e)
	}
	if _, e := read(key, ed25519.SeedSize, true); e == nil {
		t.Fatal("read exposed seed")
	}
	if e = os.Chmod(key, 0400); e != nil {
		t.Fatal(e)
	}
	if _, e := read(key, ed25519.SeedSize, true); e != nil {
		t.Fatal(e)
	}
	if _, e := read(key, ed25519.SeedSize-1, true); e == nil {
		t.Fatal("oversized file")
	}
	if e = os.Symlink(key, key+".sym"); e != nil {
		t.Fatal(e)
	}
	if _, e = read(key+".sym", 64, true); e == nil {
		t.Fatal("followed symlink")
	}
	if e = os.Link(key, key+".hard"); e != nil {
		t.Fatal(e)
	}
	if _, e = read(key, 64, true); e == nil {
		t.Fatal("accepted linked secret")
	}
}

func TestPublisherWorkflow(t *testing.T) {
	exe := testapp.Wordcount(t)
	dir := t.TempDir()
	key, bundle := filepath.Join(dir, "test.key"), filepath.Join(dir, "app.gnapp")
	must := func(args ...string) {
		t.Helper()
		if err := run(args); err != nil {
			t.Fatal(err)
		}
	}
	must("keygen", "-out", key)
	must("pack", "-key", key, "-program", exe, "-manifest", "../../examples/wordcount/app.json", "-out", bundle)
	must("inspect", bundle)
	data, e := os.ReadFile(bundle)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(key)
	if e != nil {
		t.Fatal(e)
	}
	pub := ed25519.NewKeyFromSeed(raw).Public().(ed25519.PublicKey)
	fp := gnapp.Fingerprint(base64.StdEncoding.EncodeToString(pub))
	sum := gnapp.Hash(data)
	must("verify", "-fingerprint", fp, "-sha256", strings.ToUpper(sum), bundle)
	invalid := strings.Repeat("0", 64)
	for _, p := range [][2]string{{invalid, sum}, {fp, invalid}, {sum, fp}} {
		if run([]string{"verify", "-fingerprint", p[0], "-sha256", p[1], bundle}) == nil {
			t.Fatal("accepted incorrect trust material")
		}
	}
	data[len(data)-1] ^= 1
	if e = os.WriteFile(bundle, data, 0600); e != nil {
		t.Fatal(e)
	}
	if run([]string{"verify", "-fingerprint", fp, "-sha256", gnapp.Hash(data), bundle}) == nil {
		t.Fatal("accepted modified application")
	}
}

func TestGNAppV2Release(t *testing.T) {
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	must := func(a ...string) {
		t.Helper()
		if e := run(append([]string{"v2"}, a...)); e != nil {
			t.Fatal(e)
		}
	}
	getKey := func(name string) string {
		must("keygen", "-out", file(name))
		b, e := read(file(name), ed25519.SeedSize, true)
		if e != nil {
			t.Fatal(e)
		}
		return base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(b).Public().(ed25519.PublicKey))
	}
	pub, cat := getKey("author.key"), getKey("catalog.key")
	bundle, catalog := file("notes.gnapp"), file("index.json")
	must("pack", "-key", file("author.key"), "-program", testapp.Wordcount(t), "-manifest", "../../examples/notebook/app.json", "-out", bundle)
	b, e := os.ReadFile(bundle)
	if e != nil {
		t.Fatal(e)
	}
	must("inspect", bundle)
	must("verify", "-fingerprint", gnapp.Fingerprint(pub), "-sha256", gnapp.Hash(b), bundle)
	must("catalog", "-key", file("catalog.key"), "-out", catalog, "-serial", "50", "-notes", "pocket-notes/0.9.0.gnapp=更新说明", bundle)
	must("catalog-check", "-public", cat, catalog)
	data, e := os.ReadFile(catalog)
	if e != nil {
		t.Fatal(e)
	}
	c, err := v2.VerifyCatalog(data, cat, time.Now())
	if err != nil || c.Serial != 50 || len(c.Items) != 1 || c.Items[0].Notes != "更新说明" || c.Items[0].Digest != gnapp.Hash(b) {
		t.Fatal("catalog metadata")
	}
	for _, args := range [][]string{
		{"verify", "-fingerprint", gnapp.Fingerprint(cat), "-sha256", gnapp.Hash(b), bundle},
		{"verify", "-fingerprint", gnapp.Fingerprint(pub), "-sha256", gnapp.Hash(nil), bundle},
		{"catalog-check", "-public", pub, catalog},
		{"catalog", "-key", file("catalog.key"), "-out", file("bad.json"), "-serial", "1", "-notes", "missing=xxxx", bundle},
		{"catalog", "-key", file("author.key"), "-out", file("same.json"), "-serial", "1", bundle},
	} {
		if runV2(args) == nil {
			t.Fatal("accepted", args[0])
		}
	}
}
