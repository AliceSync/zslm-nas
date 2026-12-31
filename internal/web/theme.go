package web

import (
	"bytes"
	"errors"
	"image"
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const themeLimit = 3 << 20

var colorHex = regexp.MustCompile("^#[0-9A-Fa-f]{6}$")

type theme struct {
	Format       string `json:"format"`
	Version      int    `json:"version"`
	Name         string `json:"name"`
	Mode         string `json:"mode"`
	Taskbar      string `json:"taskbar"`
	Titlebar     string `json:"titlebar"`
	Icons        string `json:"icons"`
	Accent       string `json:"accent"`
	Wallpaper    string `json:"wallpaper"`
	Start        string `json:"start"`
	End          string `json:"end"`
	Opacity      int    `json:"opacity"`
	Radius       int    `json:"radius"`
	Shortcuts    bool   `json:"shortcuts"`
	ReduceMotion bool   `json:"reduceMotion"`
	Image        []byte `json:"image,omitempty"`
}

func defaultTheme() theme {
	return theme{Format: "zslm-nas-theme", Version: 2, Mode: "system", Icons: "color", Name: "夏日海岸", Accent: "#176ddd", Wallpaper: "coast", Start: "#a3d8ff", End: "#a89cf4", Opacity: 93, Radius: 19, Shortcuts: true}
}
func (t theme) valid() bool {
	validBar := func(value string) bool { return value == "" || colorHex.MatchString(value) }
	return t.Format == "zslm-nas-theme" && t.Version == 2 &&
		slices.Contains([]string{"light", "dark", "system"}, t.Mode) && slices.Contains([]string{"color", "glass", "line"}, t.Icons) && validBar(t.Taskbar) && validBar(t.Titlebar) &&
		strings.TrimSpace(t.Name) != "" && utf8.RuneCountInString(t.Name) <= 32 &&
		strings.IndexFunc(t.Name, unicode.IsControl) < 0 && colorHex.MatchString(t.Accent) && colorHex.MatchString(t.Start) && colorHex.MatchString(t.End) &&
		slices.Contains([]string{"coast", "dusk", "plain", "gradient", "custom"}, t.Wallpaper) && t.Opacity >= 72 && t.Opacity <= 100 && t.Radius >= 4 && t.Radius <= 30 &&
		(len(t.Image) > 0) == (t.Wallpaper == "custom") && len(t.Image) <= 2<<20
}

// Accept raster data, not external URLs, CSS, SVG or code. Re-encoding
// removes EXIF, embedded profiles and any trailing data on import.
func wallpaper(b []byte) ([]byte, error) {
	bad := errors.New("壁纸仅支持 2 MiB 内的 PNG 或 JPEG，最长边 4096，最多 900 万像素")
	cfg, typ, e := image.DecodeConfig(bytes.NewReader(b))
	if e != nil || typ != "png" && typ != "jpeg" || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 4096 || cfg.Height > 4096 || cfg.Width*cfg.Height > 9000000 {
		return nil, bad
	}
	src, _, e := image.Decode(bytes.NewReader(b))
	if e != nil {
		return nil, bad
	}
	var dst bytes.Buffer
	for _, q := range []int{88, 74, 60} {
		dst.Reset()
		if e := jpeg.Encode(&dst, src, &jpeg.Options{Quality: q}); e != nil {
			return nil, bad
		}
		if dst.Len() <= 2<<20 {
			return dst.Bytes(), nil
		}
	}
	return nil, bad
}

func readTheme(path string) (theme, error) {
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return defaultTheme(), nil
	}
	if e != nil {
		return theme{}, e
	}
	var t theme
	if !st.Mode().IsRegular() || st.Size() > themeLimit {
		return t, errors.New("主题配置无效，请恢复默认外观")
	}
	f, e := os.Open(path)
	if e != nil {
		return t, e
	}
	defer f.Close()
	if err := secure.Decode(io.LimitReader(f, themeLimit+1), &t); err != nil || !t.valid() {
		return theme{}, errors.New("主题配置损坏，请恢复默认外观")
	}
	return t, nil
}

func (s *Server) themeAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	path := filepath.Join(s.dir, "themes", a.User+".json")
	if r.Method == "DELETE" {
		if err := s.alive(a); err != nil {
			return nil, err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		return defaultTheme(), nil
	}
	if r.Method == "GET" {
		return readTheme(path)
	}
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return nil, os.ErrInvalid
	}
	select {
	case s.images <- struct{}{}:
		defer func() { <-s.images }()
	default:
		return nil, errSlow
	}
	var t theme
	if err := secure.Decode(http.MaxBytesReader(w, r.Body, themeLimit), &t); err != nil || !t.valid() {
		return nil, errors.New("主题格式不受支持或超出大小限制")
	}
	if t.Wallpaper == "custom" {
		// Keep the previously sanitized image unchanged for palette-only edits.
		old, e := readTheme(path)
		if e != nil || !bytes.Equal(old.Image, t.Image) {
			t.Image, e = wallpaper(t.Image)
			if e != nil {
				return nil, e
			}
		}
	}
	if err := s.alive(a); err != nil {
		return nil, err
	}
	if r.URL.Path == "/api/theme/preview" {
		return t, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	return t, secure.Save(path, t)
}
