package web

import (
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

// A synchronizing array may finish after commit and before the next sweep.
// Do not advertise it as ready until the file service has bound that exact
// registration. The host's reply alone cannot authorize any filesystem path.
func (s *Server) reconcileInventory(reply *host.Reply) {
	refreshed := false
	for i, v := range reply.Volumes {
		if !v.Mounted || s.files.Registered(v.Name, v.RegistrationID()) {
			continue
		}
		if !refreshed {
			s.refreshHomes()
			refreshed = true
			reply.Volumes = slices.Clone(reply.Volumes)
		}
		if !s.files.Registered(v.Name, v.RegistrationID()) {
			reply.Volumes[i].Mounted = false
			reply.Volumes[i].IdentityIssue = "卷已挂载，尚未完成目录身份核验。请检查存储日志。"
		}
	}
}

// The union exists only as a listing. Every returned path, selection,
// upload, copy and mutation still names one real, checked object.
type homeListing struct {
	vault.Page
	Homes   []vault.Entry `json:"homes"`
	Limited bool          `json:"limited,omitempty"`
}

func (s *Server) personalListing(r *http.Request, a session) (homeListing, error) {
	st := s.store.Snapshot()
	who := "personal:" + a.User
	out := homeListing{Homes: s.files.VisibleHomes(a.User)}
	out.Items = []vault.Entry{}
	out.Current = vault.Entry{Dir: true, Path: "/", Rights: model.Browse}
	var key strings.Builder
	for _, v := range out.Homes {
		key.WriteString(v.Path + "\x00" + v.ETag + "\x00")
	}
	key.WriteString(strconv.FormatUint(st.Revision, 10))
	tag := secure.Digest(key.String())
	q := r.URL.Query()
	offset := 0
	cursor := ""
	if token := q.Get("cursor"); token != "" {
		b, err := base64.RawURLEncoding.Strict().DecodeString(token)
		fields := strings.Split(string(b), "\x00")
		if len(token) > 1200 || err != nil || len(fields) != 3 || fields[0] != tag {
			return out, vault.ErrChanged
		}
		offset, err = strconv.Atoi(fields[1])
		cursor = fields[2]
		if err != nil || offset < 0 || offset >= len(out.Homes) {
			return out, vault.ErrPath
		}
	}
	word := strings.ToLower(strings.TrimSpace(q.Get("q")))
	if len(word) > 255 || word != "" && q.Get("cursor") != "" {
		return out, vault.ErrPath
	}
	left := 50000
	for i := offset; i < len(out.Homes); i++ {
		root := out.Homes[i]
		if word != "" {
			err := s.files.Walk(r.Context(), who, root.Path, 50000, func(v vault.Entry) error {
				if left == 0 || len(out.Items) >= 500 {
					return vault.ErrLimit
				}
				left--
				if strings.Contains(strings.ToLower(v.Name), word) {
					out.Items = append(out.Items, v)
				}
				return nil
			})
			if errors.Is(err, vault.ErrLimit) {
				out.Limited = true
				break
			}
			if err != nil {
				return out, err
			}
			continue
		}
		if len(out.Items) < 600 {
			page, err := s.files.Page(r.Context(), who, root.Path, cursor, 600-len(out.Items))
			if err != nil {
				return out, err
			}
			out.Items = append(out.Items, page.Items...)
			cursor = page.Next
			if cursor == "" {
				continue
			}
		}
		out.Next = base64.RawURLEncoding.EncodeToString([]byte(tag + "\x00" + strconv.Itoa(i) + "\x00" + cursor))
		break
	}
	if st != s.store.Snapshot() || !slices.Equal(out.Homes, s.files.VisibleHomes(a.User)) {
		return out, vault.ErrChanged
	}
	return out, nil
}
