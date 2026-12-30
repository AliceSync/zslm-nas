package media

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

type server struct {
	data      *model.Store
	files     *vault.FS
	share     model.MediaGrant
	slots     chan struct{}
	http      *http.Server
	index     int
	failed    atomic.Bool
	discovery *discovery
}

func newServer(store *model.Store, fs *vault.FS, g model.MediaGrant) *server {
	return &server{data: store, files: fs, share: g, slots: make(chan struct{}, 8)}
}

const header = `<?xml version="1.0" encoding="utf-8"?>`

func esc(v string) string { var b strings.Builder; xml.EscapeText(&b, []byte(v)); return b.String() }
func (s *server) device() string {
	return header + `<root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:dlna="urn:schemas-dlna-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion><URLBase>` + location(s.share) + `/</URLBase>
 <device><deviceType>` + deviceURN + `</deviceType><friendlyName>` + esc(s.data.Snapshot().DeviceName()) + ` Media</friendlyName>
 <manufacturer>作死联萌</manufacturer><modelName>作死Nas</modelName><modelNumber>1</modelNumber>
 <UDN>` + uuid(s.share) + `</UDN><dlna:X_DLNADOC>DMS-1.50</dlna:X_DLNADOC>
 <serviceList>
 <service><serviceType>` + directoryURN + `</serviceType><serviceId>urn:upnp-org:serviceId:ContentDirectory</serviceId>
 <SCPDURL>/cd.xml</SCPDURL><controlURL>/control/cd</controlURL><eventSubURL>/events/cd</eventSubURL></service>
 <service><serviceType>` + connectionURN + `</serviceType><serviceId>urn:upnp-org:serviceId:ConnectionManager</serviceId>
 <SCPDURL>/cm.xml</SCPDURL><controlURL>/control/cm</controlURL><eventSubURL>/events/cm</eventSubURL></service>
 </serviceList></device></root>`
}
func asXML(w http.ResponseWriter, r *http.Request, code int, payload string) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(code)
	if r.Method != "HEAD" {
		io.WriteString(w, payload)
	}
}
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Server", serverName)
	ip, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || !slices.Contains(s.share.Clients, ip) || r.Host != net.JoinHostPort(s.share.Host, Port) || r.Header.Get("Origin") != "" || r.URL.RawQuery != "" || r.URL.RawPath != "" || !s.data.Snapshot().MediaCan(s.share.ID, s.share.Root, false) {
		http.Error(w, "forbidden", 403)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "busy", 503)
		return
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	if r.Method == "GET" || r.Method == "HEAD" {
		switch r.URL.Path {
		case "/device.xml":
			asXML(w, r, 200, s.device())
		case "/cd.xml":
			asXML(w, r, 200, scpd(false))
		case "/cm.xml":
			asXML(w, r, 200, scpd(true))
		default:
			if id, yes := strings.CutPrefix(r.URL.Path, "/media/"); yes {
				s.stream(w, r, id)
			} else {
				http.NotFound(w, r)
			}
		}
		return
	}
	if r.Method == "POST" && (r.URL.Path == "/control/cd" || r.URL.Path == "/control/cm") {
		s.soap(w, r)
		return
	}
	if r.Method == "SUBSCRIBE" || r.Method == "UNSUBSCRIBE" {
		http.Error(w, "no event subscriptions", 412)
		return
	}
	http.Error(w, "read only", 405)
}

var formats = map[string]string{
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif", ".webp": "image/webp",
	".mp3": "audio/mpeg", ".flac": "audio/flac", ".m4a": "audio/mp4", ".aac": "audio/aac", ".wav": "audio/wav", ".ogg": "audio/ogg", ".opus": "audio/ogg",
	".mp4": "video/mp4", ".m4v": "video/mp4", ".webm": "video/webm", ".mkv": "video/x-matroska", ".avi": "video/x-msvideo", ".mov": "video/quicktime", ".mpg": "video/mpeg", ".mpeg": "video/mpeg", ".ts": "video/mp2t",
}

func mediaType(p string) string { return formats[strings.ToLower(path.Ext(p))] }
func protocols() string {
	var out []string
	for _, mime := range formats {
		out = append(out, "http-get:*:"+mime+":*")
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), ",")
}
func (s *server) id(p string) string {
	if p == s.share.Root {
		return "0"
	}
	return "f" + base64.RawURLEncoding.EncodeToString([]byte(strings.TrimPrefix(p, s.share.Root+"/")))
}
func (s *server) decode(id string) (string, error) {
	if id == "0" {
		return s.share.Root, nil
	}
	if len(id) < 2 || len(id) > 2800 || id[0] != 'f' {
		return "", os.ErrPermission
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(id[1:])
	p := s.share.Root + "/" + string(b)
	if e != nil || !model.Clean(p) || s.id(p) != id || !model.Under(s.share.Root, p) {
		return "", os.ErrPermission
	}
	for _, name := range strings.Split(string(b), "/") {
		if strings.HasPrefix(name, ".") {
			return "", os.ErrPermission
		}
	}
	return p, nil
}

// Wrap the descriptor to keep range and HEAD support without exposing
// io.WriterTo. Enforce revocation between bounded reads of a long stream.
type guarded struct {
	file *os.File
	live func() bool
	w    http.ResponseWriter
}

func (g *guarded) Seek(n int64, whence int) (int64, error) { return g.file.Seek(n, whence) }
func (g *guarded) Read(b []byte) (int, error) {
	if !g.live() {
		return 0, os.ErrPermission
	}
	http.NewResponseController(g.w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	return g.file.Read(b[:min(len(b), 128<<10)])
}
func (s *server) stream(w http.ResponseWriter, r *http.Request, id string) {
	p, e := s.decode(id)
	typ := mediaType(p)
	if e != nil || typ == "" || !s.data.Snapshot().MediaCan(s.share.ID, p, true) {
		http.NotFound(w, r)
		return
	}
	if strings.Contains(r.Header.Get("Range"), ",") {
		http.Error(w, "one range only", 416)
		return
	}
	f, v, e := s.files.Read(s.share.User, p)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	live := func() bool { return r.Context().Err() == nil && s.data.Snapshot().MediaCan(s.share.ID, p, true) }
	if !live() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", typ)
	w.Header().Set("ETag", `"`+v.ETag+`"`)
	w.Header().Set("transferMode.dlna.org", "Streaming")
	w.Header().Set("contentFeatures.dlna.org", "DLNA.ORG_OP=01;DLNA.ORG_CI=0;DLNA.ORG_FLAGS=01700000000000000000000000000000")
	http.ServeContent(w, r, v.Name, v.Modified, &guarded{file: f, live: live, w: w})
}
func (s *server) item(v vault.Entry) string {
	id := s.id(v.Path)
	parent := "-1"
	title := v.Name
	if id != "0" {
		parent = s.id(path.Dir(v.Path))
	} else {
		title = s.data.Snapshot().DeviceName() + " Media"
	}
	head := ` id="` + id + `" parentID="` + parent + `" restricted="1"><dc:title>` + esc(title) + `</dc:title>`
	if v.Dir {
		return "<container" + head + "<upnp:class>object.container.storageFolder</upnp:class></container>"
	}
	typ := mediaType(v.Path)
	kind, _, _ := strings.Cut(typ, "/")
	class := map[string]string{"video": "videoItem", "audio": "audioItem.musicTrack", "image": "imageItem.photo"}[kind]
	return "<item" + head + `<upnp:class>object.item.` + class + `</upnp:class><res size="` + strconv.FormatInt(v.Size, 10) + `" protocolInfo="http-get:*:` + typ + `:*">` + location(s.share) + "/media/" + id + "</res></item>"
}

type browseInput struct {
	XMLName    xml.Name
	ObjectID   string `xml:"ObjectID"`
	Flag       string `xml:"BrowseFlag"`
	Start      uint32 `xml:"StartingIndex"`
	Count      uint32 `xml:"RequestedCount"`
	Sort       string `xml:"SortCriteria"`
	Connection int    `xml:"ConnectionID"`
}

func (s *server) browse(r *http.Request, in browseInput, rev uint32) (string, error) {
	p, e := s.decode(in.ObjectID)
	d := s.data.Snapshot()
	if e != nil || !d.MediaCan(s.share.ID, p, false) {
		return "", os.ErrNotExist
	}
	v, e := s.files.Stat(s.share.User, p)
	if e != nil {
		return "", e
	}
	var rows []vault.Entry
	valid := func(item vault.Entry) bool {
		if item.Path != s.share.Root && strings.HasPrefix(item.Name, ".") {
			return false
		}
		return item.Dir && d.MediaCan(s.share.ID, item.Path, false) || !item.Dir && mediaType(item.Name) != "" && d.MediaCan(s.share.ID, item.Path, true)
	}
	switch in.Flag {
	case "BrowseMetadata":
		if !valid(v) {
			return "", os.ErrNotExist
		}
		rows = []vault.Entry{v}
		in.Start = 0
	case "BrowseDirectChildren":
		if !v.Dir {
			return "", os.ErrNotExist
		}
		list, e := s.files.List(s.share.User, p)
		if e != nil {
			return "", e
		}
		for _, item := range list {
			if valid(item) {
				rows = append(rows, item)
			}
		}
	default:
		return "", errors.New("bad browse flag")
	}
	if in.Sort != "" && in.Sort != "+dc:title" && in.Sort != "-dc:title" {
		return "", errors.New("sort not supported")
	}
	if in.Sort == "-dc:title" {
		slices.Reverse(rows)
	}
	start := min(len(rows), int(in.Start))
	count := min(int(in.Count), 256)
	if count == 0 {
		count = 256
	}
	end := min(len(rows), start+count)
	var b strings.Builder
	b.WriteString(`<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">`)
	for _, item := range rows[start:end] {
		b.WriteString(s.item(item))
	}
	b.WriteString("</DIDL-Lite>")
	if d != s.data.Snapshot() || r.Context().Err() != nil {
		return "", os.ErrPermission
	}
	return fmt.Sprintf("<Result>%s</Result><NumberReturned>%d</NumberReturned><TotalMatches>%d</TotalMatches><UpdateID>%d</UpdateID>", esc(b.String()), end-start, len(rows), rev), nil
}
