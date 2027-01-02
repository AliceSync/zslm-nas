package web

import (
	"encoding/base64"
	"fmt"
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
	reply.Volumes = slices.Clone(reply.Volumes)
	refreshed := false
	for i, v := range reply.Volumes {
		reply.Volumes[i].LabelTag = v.LabelVersion()
		if !v.Mounted || s.files.Registered(v.Name, v.RegistrationID()) {
			continue
		}
		if !refreshed {
			s.refreshHomes()
			refreshed = true
		}
		if !s.files.Registered(v.Name, v.RegistrationID()) {
			reply.Volumes[i].Mounted = false
			reply.Volumes[i].IdentityIssue = "卷已挂载，尚未完成目录身份核验。请检查存储日志。"
		}
	}
	// Per-account reports are private. Advertise only the number of
	// bindings in each pool to the storage administrator.
	if apps := reply.AppStorage; apps != nil {
		counts := map[string]int{}
		ids := map[string]string{}
		for _, plan := range s.store.Snapshot().Tools {
			if r := plan.Storage; r.Valid() {
				counts[r.Pool]++
				ids[r.Pool] = r.Registration
			}
		}
		for _, v := range reply.Volumes {
			if n := counts[v.Name]; n > 0 {
				apps.Bindings = append(apps.Bindings, host.AppBinding{ID: fmt.Sprintf("存储工具 · %d 份个人记录", n), Directory: "system/tools", Pool: v.Name, Available: v.Mounted && ids[v.Name] == v.RegistrationID() && v.IdentityIssue == "" && v.Protection == ""})
			}
		}
	}
}

// The union exists only as a listing. Every returned path, selection,
// upload, copy and mutation still names one real, checked object.
type homeListing struct {
	vault.Page
	Homes []vault.Entry `json:"homes"`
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
	word := strings.TrimSpace(q.Get("q"))
	if word != "" {
		result, err := s.files.SearchPage(r.Context(), who, out.Homes, word, q.Get("cursor"), 150)
		if err != nil {
			return out, err
		}
		if st != s.store.Snapshot() || !slices.Equal(out.Homes, s.files.VisibleHomes(a.User)) {
			return out, vault.ErrChanged
		}
		out.Items = result.Items
		out.Next = result.Next
		return out, nil
	}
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
	for i := offset; i < len(out.Homes); i++ {
		root := out.Homes[i]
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
