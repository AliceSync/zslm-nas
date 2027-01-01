package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/addon"
)

func TestRefuseUnknownUI(t *testing.T) {
	if _, e := buildTaskFrame([]byte(`{"index.html":"<script>no</script>"}`), strings.Repeat("a", 32), "test"); e != addon.ErrDigest {
		t.Fatal(e)
	}
}
func TestReviewedUI(t *testing.T) {
	name := os.Getenv("ZSLMNAS_AUTOTASK_UI")
	if name == "" {
		t.Skip("optional reviewed release bundle")
	}
	b, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("a", 32)
	html, e := buildTaskFrame(b, id, "measured")
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{`type="importmap"`, `nonce="measured"`, id, `autotask/app.js`} {
		if !strings.Contains(html, s) {
			t.Error("missing", s)
		}
	}
	if strings.Contains(html, "登录链接") || strings.Contains(html, "__FRAME_ID__") {
		t.Fatal("provider sign in")
	}
	_, s, _ := strings.Cut(html, `type="importmap">`)
	s, _, _ = strings.Cut(s, "</script>")
	var table struct{ Imports map[string]string }
	if json.Unmarshal([]byte(s), &table) != nil || len(table.Imports) != 13 {
		t.Fatal("import map", len(table.Imports))
	}
	for name, uri := range table.Imports {
		_, data, _ := strings.Cut(uri, ",")
		body, e := base64.StdEncoding.DecodeString(data)
		if e != nil || len(body) == 0 {
			t.Fatal(name, e)
		}
		if node, e := exec.LookPath("node"); e == nil {
			cmd := exec.Command(node, "--input-type=module", "--check")
			cmd.Stdin = bytes.NewReader(body)
			if b, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("invalid %s: %.300s", name, b)
			}
		}
		if name == "autotask/network.js" && (!bytes.Contains(body, []byte("受控网络")) || bytes.Contains(body, []byte("data-proxy-fields"))) {
			t.Fatal("unmanaged routes")
		}
		for _, bad := range []string{"from './", "fetch(", "sessionStorage", "/permissions/", "headers.Authorization", "api('/login'", "api('/logout'"} {
			if strings.Contains(string(body), bad) {
				t.Error(name, "still contains", bad)
			}
		}
	}
	b[0] ^= 1
	if _, e := buildTaskFrame(b, id, "measured"); e == nil {
		t.Fatal("accepted tampered UI")
	}
}
