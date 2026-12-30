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

var (
	errDAVPrecondition = errors.New("WebDAV 文件版本或目标状态不符合请求条件")
	errDAVProperties   = errors.New("WebDAV 新建目录不支持附带属性")
)

// Each DAV endpoint maps to one share. No arbitrary XML properties, LOCK or
// filesystem paths from the client enter the policy or storage namespace.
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

func scopedDAVPath(p string, g model.Share) (string, error) {
	prefix := "/dav/" + g.Name
	if !model.Under(prefix, p) {
		return "", vault.ErrPath
	}
	return davPath("/dav"+strings.TrimPrefix(p, prefix), g.Root)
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
	login, key, auth := r.BasicAuth()
	alias, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/dav/"), "/")
	var g model.Share
	for _, share := range s.store.Snapshot().Shares {
		if share.Protocol == "webdav" && share.Name == alias {
			g = share
			break
		}
	}
	ok := g.ID != "" && g.Active(time.Now()) && g.Permits(ip(r))
	if g.Guest {
		// No anonymous access through the cloud gateway or reverse proxies.
		ok = ok && remoteLease(r) == nil && r.Header.Get("Forwarded") == "" && r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("X-Real-IP") == ""
	} else {
		ok = ok && auth && login == g.Login() && len(key) <= 128 && secure.Same(g.Digest, secure.Digest(key))
	}
	if !ok {
		if !s.auth.allow("dav:"+ip(r), 40) {
			http.Error(w, "slow down", 429)
			return
		}
		if auth {
			s.audit.record("webdav", ip(r), "WebDAV 验证失败", "", false)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="ZSLM NAS WebDAV", charset="UTF-8"`)
		http.Error(w, "share credentials required", 401)
		return
	}
	p, e := scopedDAVPath(r.URL.Path, g)
	if e != nil {
		http.Error(w, "invalid path", 400)
		return
	}
	if e = s.davMethod(w, r, g, p); e != nil {
		code, msg := status(e)
		http.Error(w, msg, code)
	}
}

func (s *Server) davMethod(w http.ResponseWriter, r *http.Request, token model.Share, p string) (result error) {
	var e error
	who := token.Principal()
	// Audit the public alias, never the internal grant ID or a credential.
	// Capture denied writes and conditional failures as well as commits.
	target := p
	switch r.Method {
	case "GET", "HEAD", "PUT", "MKCOL", "MOVE", "COPY", "DELETE":
		defer func() {
			if result != nil || r.Method != "HEAD" && (r.Method != "GET" || r.Header.Get("Range") == "") {
				s.audit.result("webdav:"+token.Name, ip(r), "WebDAV "+r.Method, target, result)
			}
		}()
	}
	authorized := func() bool {
		next, ok := s.store.Snapshot().Shared(token.ID)
		return ok && next.Active(time.Now()) && next.Permits(ip(r))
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
	case "write":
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
			davEntry(&line, token.Name, v)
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
			return errDAVProperties
		}
		e = s.files.MkdirAuthorized(who, p, authorized)
	case "PUT":
		tag := ""
		v, err := s.files.Stat(who, p)
		if err == nil {
			if token.Mode == "submit" {
				return os.ErrPermission
			}
			if !matchesTag(r, v) {
				return errDAVPrecondition
			}
			tag = v.ETag
			code = 204
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		} else if r.Header.Get("If-Match") != "" {
			return errDAVPrecondition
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
			return errDAVPrecondition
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
		to, err := scopedDAVPath(dest.Path, token)
		if err != nil {
			return err
		}
		if to == token.Root {
			return os.ErrPermission
		}
		target += " → " + to
		if r.Method == "COPY" {
			e = s.files.CopyIf(r.Context(), who, p, to, v.ETag, authorized)
		} else {
			e = s.files.MoveIf(who, p, to, v.ETag)
		}
		if errors.Is(e, os.ErrExist) {
			return errDAVPrecondition
		}
	default:
		http.Error(w, "method not supported", 405)
		return nil
	}
	if errors.Is(e, vault.ErrChanged) && (r.Header.Get("If-Match") != "" || r.Header.Get("If-None-Match") != "") {
		return errDAVPrecondition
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
func davEntry(w io.Writer, name string, v vault.Entry) {
	href := "/dav/" + name + v.Path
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
