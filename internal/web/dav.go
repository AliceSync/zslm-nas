package web

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

// WebDAV is intentionally a file-only subset. There is no LOCK, no anonymous
// sharing, no custom properties and no user-provided XML parsing.
func davPath(p, root string) (string, error) {
	if !model.Clean(root) {
		return "", vault.ErrPath
	}
	if p == "/dav" || p == "/dav/" {
		return root, nil
	}
	if !strings.HasPrefix(p, "/dav/") || strings.Contains(p, "//") {
		return "", vault.ErrPath
	}
	p = strings.TrimSuffix(strings.TrimPrefix(p, "/dav"), "/")
	if root != "/" {
		p = root + p
	}
	if !model.Clean(p) || !model.Under(root, p) {
		return "", vault.ErrPath
	}
	return p, nil
}

func (s *Server) dav(w http.ResponseWriter, r *http.Request) {
	const methods = "OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, MOVE, COPY, DELETE"
	w.Header().Set("Allow", methods)
	w.Header().Set("DAV", "1")
	if r.Method == "OPTIONS" {
		w.WriteHeader(204)
		return
	}
	if err := s.guard.Check(ip(r), false); err != nil {
		fail(w, err)
		return
	}
	who, token, ok := r.BasicAuth()
	u, found := s.store.Snapshot().Users[who]
	t, valid := u.FindDAV(secure.Digest(token), time.Now())
	if !ok || !found || !valid {
		if !s.auth.allow("dav:"+ip(r), 40) {
			http.Error(w, "slow down", 429)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="ZSLM NAS WebDAV token", charset="UTF-8"`)
		http.Error(w, "application token required", 401)
		return
	}
	p, e := davPath(r.URL.Path, t.Root)
	if e != nil {
		http.Error(w, "invalid path", 400)
		return
	}
	if e = s.davMethod(w, r, who, p, u, t); e != nil {
		code, msg := status(e)
		http.Error(w, msg, code)
	}
}

func (s *Server) davMethod(w http.ResponseWriter, r *http.Request, who, p string, u model.Account, token model.DAVToken) error {
	var e error
	authorized := func() bool {
		next := s.store.Snapshot().Users[who]
		_, ok := next.FindDAV(token.Hash, time.Now())
		return ok && next.Revision == u.Revision
	}
	// The root itself must remain a directory and cannot be manipulated.
	readOnly := r.Method == "GET" || r.Method == "HEAD" || r.Method == "PROPFIND"
	if !authorized() || !readOnly && p == token.Root {
		return os.ErrPermission
	}
	switch token.Mode {
	case "read":
		if !readOnly {
			return os.ErrPermission
		}
	case "submit":
		// DAV clients need a hierarchy to choose their upload destination.
		// Never expose file content or allow replacement through this mode.
		if r.Method != "PROPFIND" && r.Method != "PUT" && r.Method != "MKCOL" {
			return os.ErrPermission
		}
	case "inherit":
	default:
		return os.ErrPermission
	}
	code := 201
	switch r.Method {
	case "GET", "HEAD":
		return s.content(w, r, who, p, false, authorized)
	case "PROPFIND":
		depth := r.Header.Get("Depth")
		if depth != "0" && depth != "1" {
			http.Error(w, "finite depth of 0 or 1 required", 403)
			return nil
		}
		target, e := s.files.Stat(who, p)
		if e != nil {
			return e
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusMultiStatus)
		dst := downloadBody(w, r, authorized)
		if _, err := fmt.Fprint(dst, xml.Header, `<D:multistatus xmlns:D="DAV:">`); err != nil {
			panic(http.ErrAbortHandler)
		}
		var line bytes.Buffer
		emit := func(v vault.Entry) error {
			if token.Root != "/" {
				if v.Path == token.Root {
					v.Name = "/"
					v.Path = "/"
				} else {
					v.Path = strings.TrimPrefix(v.Path, token.Root)
				}
			}
			line.Reset()
			davEntry(&line, v)
			_, e := dst.Write(line.Bytes())
			return e
		}
		if err := emit(target); err != nil {
			panic(http.ErrAbortHandler)
		}
		if target.Dir && depth == "1" {
			if err := s.files.Each(r.Context(), who, p, emit); err != nil {
				panic(http.ErrAbortHandler)
			}
		}
		if _, err := fmt.Fprint(dst, "</D:multistatus>"); err != nil {
			panic(http.ErrAbortHandler)
		}
		return nil
	case "MKCOL":
		if r.ContentLength != 0 {
			http.Error(w, "no properties", 415)
			return nil
		}
		e = s.files.Mkdir(who, p)
	case "PUT":
		tag := ""
		v, err := s.files.Stat(who, p)
		if err == nil {
			if token.Mode == "submit" {
				return os.ErrPermission
			}
			if !matchesTag(r, v) {
				http.Error(w, "precondition failed", 412)
				return nil
			}
			tag = v.ETag
			code = 204
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		} else if r.Header.Get("If-Match") != "" {
			http.Error(w, "not found", 412)
			return nil
		}
		if r.ContentLength > vault.MaxFile {
			return vault.ErrLimit
		}
		_, e = s.files.Put(r.Context(), who, p, uploadBody(w, r, authorized), vault.WriteOptions{ETag: tag, Authorize: authorized})
	case "DELETE", "COPY", "MOVE":
		v, err := s.files.Stat(who, p)
		if err != nil {
			return err
		}
		if !matchesTag(r, v) {
			http.Error(w, "precondition failed", 412)
			return nil
		}
		if r.Method == "DELETE" {
			_, e = s.files.TrashIf(who, p, v.ETag)
			code = 204
			break
		}
		dest, err := url.Parse(r.Header.Get("Destination"))
		expected := "https"
		if s.demo {
			expected = "http"
		}
		if err != nil || dest.User != nil || dest.RawQuery != "" || dest.Fragment != "" || dest.Host != "" && (!strings.EqualFold(dest.Host, r.Host) || dest.Scheme != expected) {
			return vault.ErrPath
		}
		to, err := davPath(dest.Path, token.Root)
		if err != nil {
			return err
		}
		if to == token.Root {
			return os.ErrPermission
		}
		if r.Method == "COPY" {
			e = s.files.CopyIf(r.Context(), who, p, to, v.ETag, authorized)
		} else {
			e = s.files.MoveIf(who, p, to, v.ETag)
		}
		if errors.Is(e, os.ErrExist) {
			http.Error(w, "overwrite disabled", 412)
			return nil
		}
	default:
		http.Error(w, "method not supported", 405)
		return nil
	}
	s.audit.record(who, ip(r), "WebDAV "+r.Method, p, e == nil)
	if errors.Is(e, vault.ErrChanged) && (r.Header.Get("If-Match") != "" || r.Header.Get("If-None-Match") != "") {
		http.Error(w, "precondition failed", http.StatusPreconditionFailed)
		return nil
	}
	if e == nil {
		w.WriteHeader(code)
	}
	return e
}
func matchesTag(r *http.Request, v vault.Entry) bool {
	tag := `"` + v.ETag + `"`
	match := func(header string, weak bool) bool {
		for _, line := range r.Header.Values(header) {
			for _, candidate := range strings.Split(line, ",") {
				item := strings.TrimSpace(candidate)
				if weak {
					item = strings.TrimPrefix(item, "W/")
				}
				if item == "*" || item == tag {
					return true
				}
			}
		}
		return false
	}
	return (r.Header.Get("If-Match") == "" || match("If-Match", false)) && !match("If-None-Match", true)
}
func davEntry(w io.Writer, v vault.Entry) {
	href := "/dav" + v.Path
	if v.Dir && !strings.HasSuffix(href, "/") {
		href += "/"
	}
	u := url.URL{Path: href}
	fmt.Fprint(w, "<D:response><D:href>")
	xml.EscapeText(w, []byte(u.EscapedPath()))
	fmt.Fprint(w, "</D:href><D:propstat><D:prop><D:displayname>")
	xml.EscapeText(w, []byte(v.Name))
	fmt.Fprint(w, "</D:displayname>")
	if v.Dir {
		fmt.Fprint(w, "<D:resourcetype><D:collection/></D:resourcetype>")
	} else {
		fmt.Fprintf(w, "<D:resourcetype/><D:getcontentlength>%d</D:getcontentlength><D:getcontenttype>application/octet-stream</D:getcontenttype>", v.Size)
	}
	if !v.Modified.IsZero() {
		fmt.Fprintf(w, `<D:getlastmodified>%s</D:getlastmodified><D:getetag>"%s"</D:getetag>`, v.Modified.UTC().Format(http.TimeFormat), v.ETag)
	}
	fmt.Fprint(w, "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
}
