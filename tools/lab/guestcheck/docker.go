package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/docker"
)

const labRegistry = "10.194.89.2:5443"

func (g *guest) docker(mode string) error {
	budget := mode == "cancel-budget"
	if budget {
		mode = "cancel"
	}
	var st docker.Status
	read := func(action string, r docker.Request) error {
		var response struct{ Docker docker.Status }
		var e error
		if action == "" {
			e = g.call("host?op=docker", nil, &response)
		} else {
			req := map[string]any{"op": "docker", "action": action, "token": st.Token, "docker": r}
			e = g.call("host", map[string]any{"request": req}, &response)
		}
		if e != nil {
			return fmt.Errorf("docker %s: %w", action, e)
		}
		st = response.Docker
		return nil
	}
	if e := read("", docker.Request{}); e != nil {
		return e
	}
	if !st.Installed || !st.Fetch || !st.Running || !slices.Contains(st.Pools, "stone") {
		return fmt.Errorf("unready engine, installed %t, fetch %t, running %t, pools %d", st.Installed, st.Fetch, st.Running, len(st.Pools))
	}
	fmt.Printf("Docker %s, images %d, containers %d, volumes %d\n", st.Version, len(st.Images), len(st.Containers), len(st.Volumes))
	if mode == "foreign" {
		for _, c := range st.Containers {
			if c.Name == "lab-other-service" {
				if c.Managed || read("logs", docker.Request{ID: c.ID}) == nil || read("start", docker.Request{ID: c.ID}) == nil {
					return errors.New("foreign not isolated")
				}
				fmt.Println("foreign controls and logs refused")
				return nil
			}
		}
		return errors.New("fixture absent")
	}
	if mode == "containers" || mode == "pull" || mode == "pull-unavailable" || mode == "cancel" {
		if !slices.Contains(st.Sources, labRegistry) {
			if len(st.Sources) != st.Locked {
				return errors.New("lab already has custom registries")
			}
			if err := read("sources", docker.Request{Sources: []string{labRegistry}}); err != nil {
				return err
			}
		}
		image := docker.Request{Registry: labRegistry, Repository: "lab/payload", Tag: "test"}
		if mode == "cancel" {
			image.Tag = "delay"
		}
		if e := read("pull", image); e != nil {
			return e
		}
		if len(st.Jobs) < 1 {
			return errors.New("missing job")
		}
		if mode == "cancel" {
			time.Sleep(2 * time.Second)
			if budget {
				var current struct {
					Swap struct {
						Token   string
						SizeMiB int
					}
				}
				if err := g.call("host?op=swap", nil, &current); err != nil {
					return err
				}
				if current.Swap.SizeMiB != 0 || current.Swap.Token == "" {
					return errors.New("expected a fresh swap policy")
				}
				create := map[string]any{"op": "swap", "action": "create", "token": current.Swap.Token, "sizeMiB": 256}
				err := g.call("host", map[string]any{"request": create}, &current)
				if err == nil || !strings.Contains(err.Error(), "分配系统盘空间") {
					return fmt.Errorf("pull did not reserve system space: %v", err)
				}
				fmt.Println("competing allocation refused while status remained available")
			}
			if e := read("cancel", docker.Request{ID: st.Jobs[0].ID}); e != nil {
				return e
			}
		}
		until := time.Now().Add(time.Minute)
		for st.Jobs[0].Active && time.Now().Before(until) {
			time.Sleep(time.Second)
			if e := read("", docker.Request{}); e != nil {
				return e
			}
			if len(st.Jobs) == 0 {
				return errors.New("lost job")
			}
		}
		job := st.Jobs[0]
		fmt.Println("registry pull", job.Stage, job.Bytes)
		if mode == "pull-unavailable" {
			if job.Stage != "failed" || !strings.Contains(job.Message, "代理连接失败") {
				return fmt.Errorf("unavailable dedicated proxy: %s %s", job.Stage, job.Message)
			}
			return nil
		}
		if mode == "cancel" && job.Stage == "canceled" {
			return nil
		}
		if job.Stage != "done" || job.Bytes == 0 || mode == "cancel" {
			return fmt.Errorf("pull: %s", job.Message)
		}
		if mode == "pull" {
			return nil
		}
	}
	var image string
	for _, im := range st.Images {
		if slices.Contains(im.Tags, labRegistry+"/lab/payload:test") {
			image = im.ID
		}
	}
	if image == "" {
		return errors.New("fixture image not present")
	}
	if e := read("inspect", docker.Request{ID: image}); e != nil {
		return e
	}
	if st.Details == nil || !slices.Equal(st.Details.Mounts, []string{"/work"}) {
		return errors.New("wrong volume metadata")
	}
	data := docker.Mount{Pool: "stone", Name: "fixture", Target: "/work"}
	spec := docker.Spec{Name: "isolation", Image: image, CPU: 1, Memory: 96, UID: 1801, Network: "none", Args: []string{"verify"}, Env: []string{"TESTING=local"}}
	if strings.HasPrefix(mode, "docker-") {
		spec.Name = "bootcheck"
		spec.Mounts = []docker.Mount{{Pool: "stone", Name: "boottest", Target: "/work"}}
		if mode == "docker-arm" {
			if e := read("create", docker.Request{Create: &spec}); e != nil {
				return e
			}
		}
		n := slices.IndexFunc(st.Containers, func(c docker.Container) bool { return c.Name == spec.Name && c.Managed && c.Image == image })
		if n < 0 {
			return errors.New("boot fixture missing")
		}
		c := st.Containers[n]
		act := func(action string) error { return read(action, docker.Request{ID: c.ID}) }
		switch mode {
		case "docker-arm":
			if c.State != "created" || c.Auto {
				return errors.New("unexpected automatic start")
			}
			if err := act("auto-on"); err != nil {
				return err
			}
			if !slices.ContainsFunc(st.Containers, func(now docker.Container) bool { return now.ID == c.ID && now.Auto && now.State == "created" }) {
				return errors.New("failed to arm")
			}
		case "docker-verify":
			if !c.Auto || c.State != "running" {
				return errors.New("container not started on boot")
			}
			if e := act("logs"); e != nil {
				return e
			}
			if strings.Count(st.Logs, "isolated uid=1801") != 1 || !strings.Contains(st.Logs, "persisted=0") {
				return errors.New("boot logs invalid")
			}
			if e := act("stats"); e != nil {
				return e
			}
			if st.Usage == nil || st.Usage.PIDs == 0 || st.Usage.Used == 0 || st.Usage.Limit > 96<<20 {
				return errors.New("kernel stats unavailable")
			}
		case "docker-clean":
			if c.State == "running" || c.State == "paused" {
				if err := act("stop"); err != nil {
					return err
				}
			}
			if c.Auto {
				if err := act("auto-off"); err != nil {
					return err
				}
			}
			if err := act("remove"); err != nil {
				return err
			}
			if err := read("purge", docker.Request{ID: "stone/boottest"}); err != nil {
				return err
			}
		}
		fmt.Println(mode, "complete")
		return nil
	}
	makeContainer := func() error { return read("create", docker.Request{Create: &spec}) }
	if makeContainer() == nil {
		return errors.New("undeclared volume accepted")
	}
	spec.Mounts = []docker.Mount{data}
	for i := 0; i < 2; i++ {
		if i == 1 {
			spec.Network = "bridge"
			spec.Ports = []docker.Port{{Host: 39581, Guest: 8080, Protocol: "tcp"}}
		}
		if err := makeContainer(); err != nil {
			return err
		}
		var id string
		for _, v := range st.Containers {
			if v.Name == spec.Name && v.Managed && v.Image == image && v.State == "created" {
				id = v.ID
			}
		}
		if id == "" {
			return errors.New("missing managed container")
		}
		var reply any
		if err := g.call("host", map[string]any{"request": map[string]any{"op": "force-unmount-plan", "name": data.Pool}}, &reply); err == nil || !strings.Contains(err.Error(), "Docker") {
			return errors.New("attached pool released")
		}
		act := func(a string) error { return read(a, docker.Request{ID: id}) }
		if e := act("start"); e != nil {
			return e
		}
		time.Sleep(300 * time.Millisecond)
		if e := act("logs"); e != nil {
			return e
		}
		if !strings.Contains(st.Logs, fmt.Sprintf("isolated uid=1801 persisted=%d", i)) {
			return errors.New("fixture failed its isolation or persistence checks")
		}
		if e := act("stats"); e != nil {
			return e
		}
		if st.Usage == nil || st.Usage.PIDs == 0 || st.Usage.Used == 0 || st.Usage.Limit > 96<<20 {
			return errors.New("live monitoring failed")
		}
		for _, v := range []string{"pause", "unpause", "restart", "stop", "remove"} {
			if i == 0 && v == "restart" {
				continue
			}
			if err := act(v); err != nil {
				return err
			}
		}
	}
	if e := read("purge", docker.Request{ID: "stone/fixture"}); e != nil {
		return e
	}
	if e := read("remove-image", docker.Request{ID: image}); e != nil {
		return e
	}
	fmt.Println("verified isolation, binding, stop, restart, pause, resume, logs, persistence and removal")
	return nil
}
