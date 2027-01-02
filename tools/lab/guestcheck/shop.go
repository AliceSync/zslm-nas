package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/shop"
)

type upload struct {
	bytes    []byte
	revision string
}
type shopView struct {
	shop.Status
	Revision  uint64
	Instances []model.Instance
}

func (g *guest) store(online bool) error {
	var state shopView
	if err := g.call("shop", nil, &state); err != nil {
		return err
	}
	raw, e := os.ReadFile("notes.gnapp")
	if e != nil {
		return e
	}
	const id = "pocket-notes"
	digest := gnapp.Hash(raw)
	if state.Demo || !slices.ContainsFunc(state.Packages, func(p shop.Package) bool { return p.Manifest.ID == id && p.Digest == digest }) && len(state.Packages) > 0 {
		return errors.New("expected empty lab store")
	}
	do := func(action string, v map[string]any) error {
		var next shopView
		v["token"] = state.Token
		v["revision"] = state.Revision
		v["id"] = id
		v["digest"] = digest
		v["action"] = action
		if e := g.call("shop", v, &next); e != nil {
			return fmt.Errorf("shop %s: %w", action, e)
		}
		state = next
		return nil
	}
	var review shop.Review
	if len(state.Keys) == 0 && g.call("shop", upload{raw, state.Token}, &review) == nil {
		return errors.New("untrusted preview")
	}
	var keys = map[string]shop.Key{}
	for _, role := range []string{"publisher", "catalog"} {
		b, e := os.ReadFile(role + ".pub")
		if e != nil {
			return e
		}
		parts := strings.Fields(string(b))
		if len(parts) != 4 || gnapp.Fingerprint(parts[1]) != parts[3] {
			return errors.New("unexpected lab key")
		}
		key := shop.Key{Name: "本地示例", Role: role, Public: parts[1]}
		keys[role] = key
		if !slices.Contains(state.Keys, key) {
			if e = do("trust", map[string]any{"trust": key, "accept": true}); e != nil {
				return e
			}
		}
	}
	if online {
		if e = do("source", map[string]any{"accept": true, "source": shop.Source{Key: keys["catalog"].Public, URL: "https://" + labRegistry + "/catalog.json", LAN: true}}); e != nil {
			return e
		}
		if e = do("sync", map[string]any{}); e != nil {
			return e
		}
		if _, e = state.Available(digest); e != nil {
			return e
		}
		e = g.call("shop", map[string]any{"action": "online", "token": state.Token, "digest": digest}, &review)
	} else {
		raw[0] ^= 1
		if g.call("shop", upload{raw, state.Token}, &review) == nil {
			return errors.New("modified application accepted")
		}
		raw[0] ^= 1
		e = g.call("shop", upload{raw, state.Token}, &review)
	}
	if e != nil {
		return e
	}
	if review.Digest != digest || review.Manifest.ID != id || review.Manifest.Key != keys["publisher"].Public || review.Online != online {
		return errors.New("invalid review")
	}
	if e = do("install", map[string]any{"approval": review.Approval, "accept": true}); e != nil {
		return e
	}
	// The offline run has a dedicated override. The online run follows
	// the global pool after the administrator clears that override.
	expectedPool := "lake"
	if online {
		expectedPool = "stone"
	}
	if len(state.Packages) != 1 || review.Location != state.Packages[0].Location || !review.Location.Valid() || review.Location.Pool != expectedPool {
		return fmt.Errorf("unexpected private data location: got %q, expected %q", review.Location.Pool, expectedPool)
	}
	if e = do("start", map[string]any{}); e != nil {
		return e
	}
	poolAction := func(op string) error {
		var reply map[string]any
		return g.call("host", map[string]any{"request": map[string]any{"op": op, "name": expectedPool}}, &reply)
	}
	denied := func(op string) error {
		err := poolAction(op)
		var bad *responseError
		if !errors.As(err, &bad) || bad.status != 400 {
			return fmt.Errorf("wrong response to %s on in-use app data: %v", op, err)
		}
		return nil
	}
	if e = denied("unmount"); e != nil {
		return e
	}
	grant := model.Instance{App: id, User: "labadmin", Digest: digest, Enabled: true, Network: netcfg.AppNetwork{Mode: "off", Route: netcfg.Route{Mode: "inherit"}}}
	if len(state.Instances) > 0 {
		grant.ID = state.Instances[0].ID
	}
	if e = do("grant", map[string]any{"grant": grant}); e != nil {
		return e
	}
	if len(state.Instances) != 1 {
		return errors.New("expected one lab instance")
	}
	grant = state.Instances[0]
	const text = "private example"
	run := func(action, path string) error {
		var out struct {
			Page struct{ Title, Text string }
			Used int
		}
		e := g.call("shop", map[string]any{"action": "run", "id": id, "token": state.Token, "event": map[string]any{"action": action, "folder": path, "input": text}}, &out)
		if e != nil {
			return e
		}
		if out.Page.Text != text || out.Used != len(text) {
			return errors.New("private state not persisted")
		}
		return nil
	}
	if e = run("save", ""); e != nil {
		return e
	}
	if e = run("open", ""); e != nil {
		return e
	}
	path := "/stone/user/labadmin"
	if online {
		path = "/lake/user/labadmin"
	}
	if run("export", path) == nil {
		return errors.New("unauthorized export")
	}
	grant.Directories = []model.Directory{{Path: path, Access: model.All}}
	if do("grant", map[string]any{"grant": grant}) == nil {
		return errors.New("undeclared permissions")
	}
	grant.Directories[0].Access = model.Browse | model.Create
	if e = do("grant", map[string]any{"grant": grant}); e != nil {
		return e
	}
	if e = run("export", path); e != nil {
		return e
	}
	if e = run("export", path); e == nil {
		return errors.New("overwrote previous file")
	}
	if e = do("stop", map[string]any{"accept": true}); e != nil {
		return e
	}
	if run("open", "") == nil {
		return errors.New("stopped application ran")
	}
	if e = do("uninstall", map[string]any{"accept": true}); e != nil {
		return e
	}
	if !online {
		if e = poolAction("unmount"); e != nil {
			return fmt.Errorf("offline retained app: %w", e)
		}
		if e = denied("delete-plan"); e != nil {
			return e
		}
		if e = poolAction("mount"); e != nil {
			return fmt.Errorf("remount retained app: %w", e)
		}
	}
	if !state.Packages[0].Retained {
		return errors.New("private state lost")
	}
	if e = do("purge", map[string]any{"accept": true}); e != nil {
		return e
	}
	fmt.Println("verified signed review, installation, permission limits, lifecycle, cleanup, online", online)
	return nil
}
