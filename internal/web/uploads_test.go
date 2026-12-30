package web

import (
	"fmt"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestUploadHTTP(t *testing.T) {
	_, ts, b := fixture(t, true)
	other := makeBrowser(t, ts)
	other.csrf = parse(t, other.call(200, "POST", "/api/login", credential{User: "tester", Password: testPW}))["csrf"].(string)
	begin := func(path string) map[string]any {
		return parse(t, b.call(200, "POST", "/api/uploads", map[string]any{"path": path, "size": 3, "action": "begin"}))
	}
	p := begin("/local/output")
	path := "/api/uploads?id=" + p["id"].(string)
	status := parse(t, b.call(200, "GET", path, nil))
	if status["prefix"] != p["prefix"] || status["offset"] != float64(0) {
		t.Fatal(status)
	}
	other.call(403, "GET", path, nil)
	other.call(403, "POST", "/api/uploads", map[string]any{"action": "cancel", "id": p["id"]})
	for _, v := range []struct {
		offset, code int
		digest       string
	}{{1, 409, "abc"}, {0, 400, "def"}, {0, 200, "abc"}, {0, 409, "abc"}} {
		b.call(v.code, "PUT", fmt.Sprintf("%s&offset=%d", path, v.offset), "abc", "X-Upload-Prefix", p["prefix"].(string), "X-Chunk-SHA256", secure.Digest(v.digest))
	}
	logs := string(b.call(200, "GET", "/api/logs?view=system", nil))
	if !strings.Contains(logs, "写入上传分块") || !strings.Contains(logs, "/local/output") || strings.Contains(logs, p["id"].(string)) || strings.Contains(logs, secure.Digest("def")) {
		t.Fatal("missing or sensitive chunk failure record")
	}
	receipt := parse(t, b.call(200, "GET", path, nil))
	if receipt["sha256"] != secure.Digest("abc") {
		t.Fatal(receipt)
	}
	if got := b.call(200, "GET", "/api/content?path=/local/output", nil); string(got) != "abc" {
		t.Fatal("unexpected content")
	}
	p = begin("/local/retry")
	b.call(200, "POST", "/api/uploads", map[string]any{"action": "cancel", "id": p["id"]})
	b.call(403, "GET", "/api/uploads?id="+p["id"].(string), nil)
	if s := b.call(200, "GET", "/api/uploads", nil); string(s) != "[]\n" {
		t.Fatal(string(s))
	}
	begin("/local/restart")
	b.call(200, "POST", "/api/logout", map[string]any{})
	b.csrf = parse(t, b.call(200, "POST", "/api/login", credential{User: "tester", Password: testPW}))["csrf"].(string)
	if s := b.call(200, "GET", "/api/uploads", nil); string(s) != "[]\n" {
		t.Fatal(string(s))
	}
}
