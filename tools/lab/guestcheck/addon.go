package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AliceSync/zslm-nas/gnapp"
	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/shop"
	"os"
	"time"
)

const component = "addons/autotask"

type componentView struct {
	Status   *addon.Status
	Revision uint64
	Grant    *model.Instance
	Adapter  *shop.Package
	Usage    *addon.Usage
}

func (g *guest) addon(mode string) error {
	var v componentView
	refresh := func() error {
		v = componentView{}
		if err := g.call(component, nil, &v); err != nil {
			return err
		}
		if v.Status == nil {
			return errors.New("no status")
		}
		fmt.Printf("AutoTask version=%s inactive=%v running=%v enabled=%v data=%v snapshot=%s\n", v.Status.Version, v.Status.Inactive, v.Status.Running, v.Status.Enabled, v.Status.Data, v.Status.Checkpoint)
		return nil
	}
	if err := refresh(); err != nil {
		return err
	}
	do := func(action string, fields map[string]any) error {
		fields["token"] = v.Status.Token
		fields["action"] = action
		fields["revision"] = v.Revision
		fields["accept"] = true
		var result any
		if err := g.call(component, fields, &result); err != nil {
			return fmt.Errorf("%s: %w", action, err)
		}
		return refresh()
	}
	run := func(ops ...string) error {
		for _, op := range ops {
			if err := do(op, map[string]any{}); err != nil {
				return err
			}
		}
		return nil
	}
	switch mode {
	case "addon-run", "addon-off", "addon-files":
		return g.testTasks(v, mode)
	case "addon-install":
		if v.Status.Installed || v.Status.Data {
			return errors.New("install requires an empty lab")
		}
		raw, e := os.ReadFile("autotask.tar.gz")
		if e != nil || gnapp.Hash(raw) != addon.Releases()[0].SHA256 {
			return addon.ErrDigest
		}
		if e = g.call(component, upload{raw, v.Status.Token}, &v); e != nil {
			return e
		}
		if e = refresh(); e != nil {
			return e
		}
		if !v.Status.Enabled || !v.Status.Running || v.Usage == nil || v.Grant != nil || v.Adapter == nil {
			return errors.New("bad initial configuration")
		}
	case "addon-verify":
		if !v.Status.Running || v.Usage == nil || v.Adapter == nil {
			return errors.New("invalid managed instance")
		}
		if e := run("disable", "stop", "snapshot", "start", "stop", "rollback", "start"); e != nil {
			return e
		}
		if !v.Status.Running || v.Status.Enabled || v.Status.Checkpoint == "" {
			return errors.New("restored state")
		}
	case "addon-enable", "addon-disable":
		if v.Adapter == nil {
			return errors.New("no adapter")
		}
		grant := model.Instance{App: model.TaskService, User: "labadmin", Digest: v.Adapter.Digest, Enabled: mode == "addon-enable", Directories: []model.Directory{{Path: "/lake/user/labadmin", Access: model.Browse | model.Read | model.Create}}, Network: netcfg.AppNetwork{Mode: "list", Route: netcfg.Route{Mode: "custom", Proxy: "http://127.0.0.1:16789"}, Rules: []netcfg.Destination{{Protocol: "http", Target: "task.example.org", Port: 80}}}}
		if v.Grant != nil {
			grant.ID = v.Grant.ID
		}
		if err := do("grant", map[string]any{"grant": grant}); err != nil {
			return err
		}
		if v.Grant == nil || v.Grant.Enabled != grant.Enabled {
			return errors.New("wrong grant")
		}
	case "addon-clean":
		if v.Status.Installed {
			if v.Status.Version != "2.2.0-rc.1" {
				return errors.New("unrecognized version")
			}
			if e := run("uninstall"); e != nil {
				return e
			}
		}
		if v.Status.Data {
			if e := run("purge"); e != nil {
				return e
			}
		}
		if v.Status.Installed || v.Status.Data || v.Grant != nil {
			return errors.New("unexpected residual data")
		}
	}
	return nil
}

func (g *guest) testTasks(v componentView, mode string) error {
	call := func(method, route, body string, out any) error {
		var reply addon.Response
		if e := g.call(component+"/request", addon.Request{Path: "/api/" + route, Method: method, Body: body}, &reply); e != nil {
			return e
		}
		if reply.Status < 200 || reply.Status >= 300 {
			return fmt.Errorf("task %s: %d %.140s", route, reply.Status, reply.Body)
		}
		return json.Unmarshal(reply.Body, out)
	}
	type task struct {
		ID, Name string
		Revision int
		Enabled  bool
	}
	var state struct{ Tasks []task }
	if e := call("GET", "state", "", &state); e != nil {
		return e
	}
	var t task
	for _, x := range state.Tasks {
		if x.Name != "local-lab" {
			return errors.New("non-lab task exists")
		}
		t = x
	}
	if t.ID == "" {
		if e := call("POST", "tasks", `{"name":"local-lab","trigger":{"type":"manual"},"action":{"type":"http","request":{"url":"http://task.example.org/lab-test","contains":"local-only-content"}}}`, &t); e != nil {
			return e
		}
	}
	if len(t.ID) != 26 || t.Enabled {
		return errors.New("bad fixture")
	}
	if mode == "addon-files" {
		const dir = "/lake/user/labadmin"
		userAction := func(action, folder string) error {
			var reply any
			return g.call(component, map[string]any{"action": action, "token": v.Status.Token, "accept": true, "revision": v.Revision, "folder": folder, "file": "lab-task.json", "task": t.ID}, &reply)
		}
		if userAction("export", "/stone/user/labadmin") == nil {
			return errors.New("unapproved directory")
		}
		if err := userAction("export", dir); err != nil {
			return err
		}
		if userAction("export", dir) == nil {
			return errors.New("overwrote definition")
		}
		if err := userAction("import", dir); err != nil {
			return err
		}
		if e := call("GET", "state", "", &state); e != nil {
			return e
		}
		if len(state.Tasks) < 2 {
			return errors.New("missing task")
		}
		for _, x := range state.Tasks {
			if x.Enabled {
				return errors.New("enabled imported task")
			}
		}
		fmt.Println("verified directory grants and import without activation")
		return nil
	}
	var r struct{ ID string }
	route := "tasks/" + t.ID + "/run"
	if e := call("POST", route, fmt.Sprintf(`{"revision":%d}`, t.Revision), &r); e != nil {
		return e
	}
	for i := 0; i < 65; i++ {
		time.Sleep(time.Second / 2)
		var result struct {
			Status, Error string
			Ended         *time.Time
		}
		if e := call("GET", "runs/"+r.ID, "", &result); e != nil {
			return e
		}
		if result.Ended != nil {
			fmt.Println("job status", result.Status)
			if (result.Status == "success") != (mode == "addon-run") {
				return fmt.Errorf("unexpected result %.150s", result.Error)
			}
			return nil
		}
	}
	return errors.New("lab task timeout")
}
