package web

import (
	"bytes"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Decode only bounded raster images, then crop and re-encode. Metadata,
// animation frames and embedded active content never reach other requests.
func avatarImage(b []byte) ([]byte, error) {
	bad := errors.New("仅支持 2 MiB 以内、边长不超过 4096 且不超过 800 万像素的 PNG、JPEG 或 GIF 图片")
	cfg, kind, e := image.DecodeConfig(bytes.NewReader(b))
	if e != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 4096 || cfg.Height > 4096 || cfg.Width*cfg.Height > 8000000 || kind != "png" && kind != "jpeg" && kind != "gif" {
		return nil, bad
	}
	src, _, e := image.Decode(bytes.NewReader(b))
	if e != nil {
		return nil, bad
	}
	rect := src.Bounds()
	n := min(rect.Dx(), rect.Dy())
	if n < 1 {
		return nil, bad
	}
	left, top := rect.Min.X+(rect.Dx()-n)/2, rect.Min.Y+(rect.Dy()-n)/2
	dst := image.NewRGBA(image.Rect(0, 0, 192, 192))
	for y := range 192 {
		for x := range 192 {
			dst.Set(x, y, src.At(left+(2*x+1)*n/384, top+(2*y+1)*n/384))
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, dst); err != nil {
		return nil, bad
	}
	return out.Bytes(), nil
}
func (s *Server) avatarFile(user string) string { return filepath.Join(s.dir, "avatars", user+".png") }
func (s *Server) hasAvatar(user string) bool {
	st, err := os.Lstat(s.avatarFile(user))
	return err == nil && st.Mode().IsRegular() && st.Size() <= 256<<10
}
func (s *Server) avatarAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	file := s.avatarFile(a.User)
	switch r.Method {
	case "GET":
		if !s.hasAvatar(a.User) {
			return nil, os.ErrNotExist
		}
		b, e := os.ReadFile(file)
		if e != nil {
			return nil, e
		}
		w.Header().Set("Content-Type", "image/png")
		_, e = w.Write(b)
		return nil, e
	case "DELETE":
		if e := os.Remove(file); e != nil && !os.IsNotExist(e) {
			return nil, e
		}
		return success, nil
	case "PUT":
		if !s.auth.allow("avatar:"+a.User, 16) {
			return nil, errSlow
		}
		select {
		case s.images <- struct{}{}:
			defer func() { <-s.images }()
		default:
			return nil, errSlow
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if err != nil {
			return nil, errors.New("图片超过 2 MiB 或读取失败")
		}
		data, err := avatarImage(b)
		if err != nil {
			return nil, err
		}
		if err = s.alive(a); err != nil {
			return nil, err
		}
		if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			return nil, err
		}
		return success, secure.Replace(file, data)
	}
	return nil, os.ErrPermission
}
