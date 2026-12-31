package web

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersonalThemePreviewAndRestore(t *testing.T) {
	s, ts, owner := fixture(t, true)
	const path = "/api/theme"
	read := func(data []byte) theme {
		t.Helper()
		var out theme
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	get := func(b *browser) theme { return read(b.call(200, "GET", path, nil)) }
	other := makeBrowser(t, ts)
	other.call(401, "GET", path, nil)
	owner.call(200, "POST", "/api/policy", map[string]any{"action": "addUser", "name": "winter", "role": "member", "newPassword": testPW, "revision": s.store.Snapshot().Revision})
	other.csrf = parse(t, other.call(200, "POST", "/api/login", credential{User: "winter", Password: testPW}))["csrf"].(string)
	cfg := get(other)
	cfg.Wallpaper = "custom"
	cfg.Name = "清晨"
	cfg.Mode = "dark"
	cfg.Taskbar = "#fefefe"
	cfg.Titlebar = "#102a49"
	cfg.Icons = "line"
	var buf bytes.Buffer
	raster := image.NewRGBA(image.Rect(0, 0, 42, 14))
	raster.Set(0, 0, color.White)
	if err := png.Encode(&buf, raster); err != nil {
		t.Fatal(err)
	}
	cfg.Image = append(buf.Bytes(), []byte("<script>no-script</script>")...)
	cleaned := read(other.call(200, "POST", path+"/preview", cfg))
	if _, e := jpeg.Decode(bytes.NewReader(cleaned.Image)); e != nil || bytes.Contains(cleaned.Image, []byte("no-script")) || get(other).Name == cfg.Name {
		t.Fatal("unsafe preview or mutated settings", e)
	}
	other.call(403, "PUT", path, cfg, "X-CSRF-Token", "no")
	other.call(200, "PUT", path, cleaned)
	if got := get(other); got.Name != cfg.Name || get(owner).Name == cfg.Name || got.Mode != "dark" || got.Icons != "line" || got.Taskbar != cfg.Taskbar || got.Titlebar != cfg.Titlebar || get(owner).Mode != "system" {
		t.Fatal("theme scope")
	}
	first := get(other)
	first.Accent = "#334455"
	other.call(200, "PUT", path, first)
	if !bytes.Equal(first.Image, get(other).Image) {
		t.Fatal("image was recompressed")
	}
	other.call(200, "DELETE", path, nil)
	if get(other).Name != defaultTheme().Name {
		t.Fatal("did not reset")
	}
	if e := os.WriteFile(filepath.Join(s.dir, "themes", "winter.json"), []byte("bad"), 0600); e != nil {
		t.Fatal(e)
	}
	other.call(400, "GET", path, nil)
	other.call(200, "PUT", path, defaultTheme())
}
func TestThemeInputRestrictions(t *testing.T) {
	_, _, b := fixture(t, true)
	cfg := defaultTheme()
	for _, bad := range []func(*theme){
		func(c *theme) { c.Version++ },
		func(c *theme) { c.Mode = "midnight" },
		func(c *theme) { c.Taskbar = "var(--x)" },
		func(c *theme) { c.Titlebar = "#11223344" },
		func(c *theme) { c.Icons = "https://example.invalid" },
		func(c *theme) { c.Accent = "#335577;url(https://example.invalid)" },
		func(c *theme) { c.Wallpaper = "https://example.invalid" },
		func(c *theme) { c.Opacity = 0 },
		func(c *theme) { c.Radius = 300 },
		func(c *theme) { c.Name = strings.Repeat("冬", 33) },
		func(c *theme) { c.Wallpaper = "custom"; c.Image = []byte("<svg/>") },
		func(c *theme) { c.Image = []byte{1} },
		func(c *theme) { c.Wallpaper = "custom"; c.Image = make([]byte, 2<<20+1) },
	} {
		badCfg := cfg
		bad(&badCfg)
		b.call(400, "POST", "/api/theme/preview", badCfg)
	}
	x, _ := json.Marshal(cfg)
	b.call(400, "PUT", "/api/theme", string(x[:len(x)-1])+`,"css":"body{}"}`, "Content-Type", "application/json")
}
