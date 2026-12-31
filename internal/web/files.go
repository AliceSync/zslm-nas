package web

import (
	"errors"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

var safeTypes = map[string]string{
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif", ".webp": "image/webp", ".avif": "image/avif",
	".mov": "video/quicktime", ".m4v": "video/mp4", ".mkv": "video/x-matroska", ".m4a": "audio/mp4", ".opus": "audio/ogg", ".aac": "audio/aac", ".mp4": "video/mp4", ".webm": "video/webm", ".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".wav": "audio/wav", ".flac": "audio/flac",
	".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8", ".log": "text/plain; charset=utf-8",
	".csv": "text/plain; charset=utf-8", ".json": "text/plain; charset=utf-8",
}

// Always serve arbitrary files as attachments. Only inert media types may be
// embedded. In particular HTML, XML, SVG and scripts never run in this origin.
func (s *Server) content(w http.ResponseWriter, r *http.Request, who, p string, inline bool, authorize func() bool) error {
	r, leave, e := s.ioGate.enter(w, r, p)
	if e != nil {
		return e
	}
	defer leave()
	f, v, e := s.files.Read(who, p)
	if e != nil {
		return e
	}
	defer f.Close()
	if r.URL.Path == "/api/content" {
		if tag := r.URL.Query().Get("etag"); tag != "" && tag != v.ETag {
			return vault.ErrChanged
		}
	}
	mimeType := "application/octet-stream"
	mode := "attachment"
	if t := safeTypes[strings.ToLower(path.Ext(p))]; inline && t != "" {
		mimeType = t
		mode = "inline"
	}
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType(mode, map[string]string{"filename": v.Name}))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("ETag", `"`+v.ETag+`"`)
	if r.URL.Path == "/api/content" && r.Header.Get("Range") == "" {
		s.audit.record(strings.TrimPrefix(who, "personal:"), ip(r), "读取文件", p, true)
	}
	writer := downloadBody(w, r, func() bool { return authorize() && s.store.Snapshot().Can(who, p, model.Browse|model.Read) })
	http.ServeContent(&responseStream{w, writer}, r, v.Name, v.Modified, f)
	return nil
}

// Personal mode evaluates ordinary folder grants even for administrators.
// Administrative clients (including system file pickers) retain their own
// identity. The browser cannot select a different account or elevate a user.
func filePrincipal(r *http.Request, a session) (string, error) {
	switch r.URL.Query().Get("view") {
	case "admin":
		if a.Admin {
			return a.User, nil
		}
	case "personal":
		if a.Admin {
			return "personal:" + a.User, nil
		}
		return a.User, nil
	case "":
		return a.User, nil
	}
	return "", os.ErrPermission
}

func (s *Server) fileAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	who, err := filePrincipal(r, a)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	// Global recycle-bin operations require a deliberate admin scope,
	// even for a signed-in administrator who knows another entry's ID.
	recycle := who
	if a.Admin && q.Get("view") != "admin" {
		recycle = "personal:" + a.User
	}
	p := q.Get("path")
	if p == "" {
		p = "/"
	}
	if !model.Clean(p) {
		return nil, vault.ErrPath
	}
	switch r.URL.Path {
	case "/api/stat":
		return s.files.Stat(who, p)
	case "/api/trash":
		if q.Get("paged") == "1" {
			return s.files.BinPage(r.Context(), recycle, q.Get("cursor"), 300)
		}
		return s.files.Bin(recycle)
	case "/api/content":
		return nil, s.content(w, r, who, p, q.Get("inline") == "1", s.sessionFlow(a))
	case "/api/archive":
		r, leave, err := s.ioGate.enter(w, r, p)
		if err != nil {
			return nil, err
		}
		defer leave()
		v, e := s.files.Stat(who, p)
		if e != nil {
			return nil, e
		}
		if tag := q.Get("etag"); tag != "" && tag != v.ETag {
			return nil, vault.ErrChanged
		}
		if !v.Dir || p == "/" || v.Rights&model.Read == 0 {
			return nil, os.ErrPermission
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": v.Name + ".zip"}))
		dst := downloadBody(w, r, s.sessionFlow(a))
		e = s.files.Zip(r.Context(), who, p, dst)
		s.audit.result(a.User, ip(r), "打包下载", p, e)
		if e != nil {
			if dst.started {
				panic(http.ErrAbortHandler)
			}
			w.Header().Del("Content-Disposition")
			return nil, e
		}
		return nil, nil
	case "/api/search":
		word := strings.ToLower(strings.TrimSpace(q.Get("q")))
		if word == "" || len(word) > 255 {
			return nil, errors.New("请输入有效的文件名片段")
		}
		out := []vault.Entry{}
		e := s.files.Walk(r.Context(), who, p, 50000, func(v vault.Entry) error {
			if strings.Contains(strings.ToLower(v.Name), word) {
				if len(out) >= 500 {
					return vault.ErrLimit
				}
				out = append(out, v)
			}
			return nil
		})
		if e != nil && !errors.Is(e, vault.ErrLimit) {
			return nil, e
		}
		return map[string]any{"items": out, "limited": e != nil}, nil
	}
	switch r.Method {
	case "GET":
		if q.Get("paged") == "1" {
			return s.files.Page(r.Context(), who, p, q.Get("cursor"), 600)
		}
		current, e := s.files.Stat(who, p)
		if e != nil {
			return nil, e
		}
		items, e := s.files.List(who, p)
		return map[string]any{"current": current, "items": items}, e
	case "PUT":
		if r.ContentLength > vault.MaxFile {
			return nil, vault.ErrLimit
		}
		r, leave, err := s.ioGate.enter(w, r, p)
		if err != nil {
			return nil, err
		}
		defer leave()
		authorize := s.sessionFlow(a)
		tag := q.Get("etag")
		opts := vault.WriteOptions{ETag: tag, SHA256: q.Get("sha256"), Authorize: authorize}
		n, e := s.files.Put(r.Context(), who, p, uploadBody(w, r, authorize), opts)
		action := "上传文件"
		if tag != "" {
			action = "更新文件"
		}
		s.audit.result(a.User, ip(r), action, p, e)
		return map[string]int64{"bytes": n}, e
	}
	var in struct {
		Action  string `json:"action"`
		Path    string `json:"path"`
		To      string `json:"to"`
		ID      string `json:"id"`
		ETag    string `json:"etag"`
		Confirm string `json:"confirm"`
	}
	if e := input(w, r, &in); e != nil {
		return nil, e
	}
	var out any = success
	var e error
	target := in.Path
	switch in.Action {
	case "mkdir":
		e = s.files.Mkdir(who, in.Path)
	case "move":
		e = s.files.MoveIf(who, in.Path, in.To, in.ETag)
		target += " → " + in.To
	case "copy":
		r, leave, err := s.ioGate.enter(w, r, in.Path, in.To)
		if err != nil {
			return nil, err
		}
		defer leave()
		e = s.files.CopyIf(r.Context(), who, in.Path, in.To, in.ETag, s.sessionFlow(a))
		target += " → " + in.To
	case "trash":
		out, e = s.files.TrashIf(who, in.Path, in.ETag)
	case "purge", "restore":
		if in.Action == "purge" {
			if in.Confirm != "PURGE" {
				return nil, errors.New("需要输入 PURGE 确认永久删除")
			}
			if err := s.alive(a); err != nil {
				return nil, err
			}
		}
		target, e = s.files.RestorePath(recycle, in.ID, in.Action == "purge")
	case "sha256":
		var sum string
		sum, e = s.files.ChecksumIf(r.Context(), who, in.Path, in.ETag)
		out = map[string]string{"sha256": sum}
	default:
		return nil, errors.New("无效文件操作")
	}
	s.audit.result(a.User, ip(r), "文件 · "+in.Action, target, e)
	return out, e
}
