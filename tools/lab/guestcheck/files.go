package main

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/vault"
)

// Exercise the real Web unit restrictions (including the Debian archive codec)
// and verify the published bytes rather than relying only on a job outcome.
func (g *guest) job(q vault.Work) (vault.Result, error) {
	const route = "file-jobs?view=personal"
	var j struct {
		ID, State, Error string
		Result           vault.Result
	}
	if err := g.call(route, q, &j); err != nil {
		return j.Result, err
	}
	id := j.ID
	end := time.Now().Add(40 * time.Second)
	for id != "" && time.Now().Before(end) {
		time.Sleep(300 * time.Millisecond)
		if err := g.call(route+"&id="+id, nil, &j); err != nil {
			return j.Result, err
		}
		switch j.State {
		case "done":
			return j.Result, nil
		case "queued", "running":
		default:
			return j.Result, fmt.Errorf("%s %s %s: %s", q.Action, q.Format, j.State, j.Error)
		}
	}
	return j.Result, errors.New("file job did not complete")
}

func (g *guest) files() error {
	id := rand.Text()
	a, b := "/stone/user/labadmin/"+id, "/lake/user/labadmin/"+id
	payload := []byte("作死Nas · 0.9.0 " + id + "\n")
	sum := sha512.Sum512(payload)
	stat := func(path string) (vault.FileRef, error) {
		var r vault.FileRef
		e := g.call("stat?view=personal&path="+url.QueryEscape(path), nil, &r)
		if e == nil && (r.Path != path || r.ETag == "") {
			e = errors.New("missing file reference")
		}
		return r, e
	}
	var out any
	if e := g.call("files?view=personal", map[string]string{"action": "mkdir", "path": a}, &out); e != nil {
		return e
	}
	for _, name := range []string{"便笺.txt", "skip.txt"} {
		if e := g.call("files?view=personal&path="+url.QueryEscape(a+"/"+name), upload{bytes: payload}, &out); e != nil {
			return e
		}
	}
	src, e := stat(a)
	if e != nil {
		return e
	}
	info, e := g.job(vault.Work{Action: "size", Items: []vault.FileRef{src}})
	if e != nil {
		return e
	}
	if info.Files != 2 || info.Bytes != 2*int64(len(payload)) {
		return fmt.Errorf("size report %d/%d", info.Files, info.Bytes)
	}
	for _, format := range []string{"zip", "tar.gz", "7z"} {
		to := b + "." + format
		compressed, e := g.job(vault.Work{Action: "pack", Items: []vault.FileRef{src}, To: to, Format: format})
		if e != nil {
			return e
		}
		if compressed.Output == nil || compressed.Output.Path != to {
			return errors.New("archive not published")
		}
		sel := id + "/便笺.txt"
		preview, e := g.job(vault.Work{Action: "preview", Items: []vault.FileRef{*compressed.Output}})
		if e != nil {
			return e
		}
		if !slices.ContainsFunc(preview.Members, func(m vault.Member) bool { return m.Name == sel && m.Size == int64(len(payload)) }) {
			return errors.New("archive preview missing name or size")
		}
		folder := a + "-" + format
		_, e = g.job(vault.Work{Action: "extract", Items: []vault.FileRef{*compressed.Output}, To: folder, Selection: []string{sel}})
		if e != nil {
			return e
		}
		if _, e = stat(folder + "/" + id + "/skip.txt"); e == nil {
			return errors.New("unselected file extracted")
		}
		item, e := stat(folder + "/" + sel)
		if e != nil {
			return e
		}
		report, e := g.job(vault.Work{Action: "checksum", Format: "sha512", Items: []vault.FileRef{item}, Expected: hex.EncodeToString(sum[:])})
		if e != nil {
			return e
		}
		if len(report.Hashes) != 1 || report.Hashes[0].Match == nil || !*report.Hashes[0].Match {
			return errors.New("file verification failed")
		}
		fmt.Println("verified cross-pool preview, selection and SHA-512", format)
	}
	return nil
}

// New members should have exactly one private root per pool. Check quota
// including personal trash through a separate session with no admin cookies.
func (g *guest) member(count int) error {
	volumes := []string{"stone", "lake"}
	if count == 3 {
		volumes = append(volumes, "spare")
	}
	var before struct{ Revision uint64 }
	if e := g.call("policy", nil, &before); e != nil {
		return e
	}
	name, password := "qa"+strings.ToLower(rand.Text()[:10]), rand.Text()
	var out any
	if e := g.call("policy", map[string]any{"action": "addUser", "role": "member", "name": name, "newPassword": password, "quota": 5, "revision": before.Revision}, &out); e != nil {
		return e
	}
	j, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	c := guest{origin: g.origin, client: &http.Client{Transport: g.client.Transport, CheckRedirect: g.client.CheckRedirect, Timeout: g.client.Timeout, Jar: j}}
	var login struct{ Role, CSRF, SSH string }
	if e := c.call("login", map[string]string{"user": name, "password": password}, &login); e != nil {
		return e
	}
	if login.Role != "member" || login.CSRF == "" || login.SSH != "" {
		return errors.New("unexpected member role or host access")
	}
	c.token = login.CSRF
	denied := func(expected int, route string, body any) error {
		e := c.call(route, body, &out)
		var rejected *responseError
		if !errors.As(e, &rejected) || rejected.status != expected {
			return fmt.Errorf("%s expected HTTP %d, got %v", route, expected, e)
		}
		return nil
	}
	if err := denied(403, "files?view=admin&path=/", nil); err != nil {
		return err
	}
	type entry struct{ Path string }
	var page struct{ Homes, Items []entry }
	if e := c.call("homes", nil, &page); e != nil {
		return e
	}
	if len(page.Homes) != count || len(page.Items) != 0 {
		return errors.New("unexpected initial membership or visible items")
	}
	for _, pool := range volumes {
		path := "/" + pool + "/user/" + name
		if !slices.Contains(page.Homes, entry{path}) {
			return fmt.Errorf("missing new member root on %s", pool)
		}
		for _, other := range []string{"/user/labadmin", "/system"} {
			if e := denied(403, "files?view=personal&path=/"+pool+other, nil); e != nil {
				return e
			}
		}
		if e := c.call("files?view=personal&path="+path+"/test", upload{bytes: []byte("12345")}, &out); e != nil {
			return e
		}
		if e := denied(507, "files?view=personal&path="+path+"/overflow", upload{bytes: []byte("x")}); e != nil {
			return e
		}
	}
	if e := c.call("homes", nil, &page); e != nil {
		return e
	}
	if len(page.Items) != count {
		return errors.New("duplicate file names lost in member view")
	}
	for _, pool := range volumes {
		path := "/" + pool + "/user/" + name
		if !slices.Contains(page.Items, entry{path + "/test"}) {
			return errors.New("mixed member files")
		}
		if e := c.call("files?view=personal", map[string]string{"action": "trash", "path": path + "/test"}, &out); e != nil {
			return e
		}
		if e := denied(507, "files?view=personal&path="+path+"/overflow", upload{bytes: []byte("x")}); e != nil {
			return e
		}
	}
	fmt.Println("verified new member, private paths, independent quota and trash on", count, "pools")
	return nil
}
