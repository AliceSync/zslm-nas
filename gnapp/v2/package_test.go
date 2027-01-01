package v2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/testapp"
)

func TestBundleAndRuntimeBoundary(t *testing.T) {
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(testapp.Notebook(t))
	if e != nil {
		t.Fatal(e)
	}
	m := Manifest{ID: "note", Name: "便笺", Publisher: "lab", Summary: "Sample", Version: "0.9.1-rc.2", Minimum: "0.9.0", Resources: Resources{32, 96, 40, 24}, Schema: 1}
	raw, e := Pack(m, b, key)
	if e != nil {
		t.Fatal(e)
	}
	got, data, e := Verify(raw)
	if e != nil || !got.Valid() || !bytes.Equal(data, b) {
		t.Fatal(e)
	}
	for _, at := range []int{0, len(Magic), 18, 47, len(raw) - len(b) - 1, len(raw) - 1} {
		raw[at] ^= 1
		if _, _, e := Verify(raw); e == nil {
			t.Fatalf("accepted invalid byte at %d", at)
		}
		raw[at] ^= 1
	}
	for _, v := range [][]Permission{{{"modify", "bad"}}, {{"tcp", ""}}, {{"list", "ok"}, {"list", "again"}}, {{"exec", "bad"}}} {
		x := got
		x.Permissions = v
		if x.Valid() {
			t.Error(v)
		}
	}
	for _, id := range []string{"sys-internal", "gn-media", "autotask", "x/../a"} {
		if ID(id) {
			t.Error(id)
		}
	}
	if VersionCompare("0.9.2", "0.9.2-rc.3") <= 0 || VersionCompare("0.9.2-rc.3", "0.9.2-rc.4") >= 0 {
		t.Fatal("candidate sort")
	}
	if _, e = DecodePage([]byte(`{"title":"便笺","text":"<script>plain</script>"}`)); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{`{"title":"demo","script":"command"}`, `{"title":"demo","write":{"name":"../x","operation":"create"}}`, `{"title":"demo","buttons":[{"action":"tick","label":"run"}]}`, `{"title":"demo","network":{"method":"GET","url":"https://example.org"},"save":true}`, `{"title":"demo"}{}`} {
		if _, e = DecodePage([]byte(s)); e == nil {
			t.Error(s)
		}
	}
	if (Request{Action: "hello", Input: strings.Repeat("a", 8193)}).Valid() || Action("health") || Action("tick") {
		t.Fatal("event validation")
	}
}
