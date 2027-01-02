package docker

import (
	"errors"
	"slices"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Demo is purely in memory. It must not inspect the developer's engine,
// resolve a registry or execute a worker.
type Demo struct{ state Status }

// NewEmptyDemo creates an independently selectable library without the sample image.
func NewEmptyDemo() *Demo {
	d := new(Demo)
	_, _ = d.Do("", "", Request{}, nil)
	d.state.Images = nil
	return d
}

func (d *Demo) Do(action, token string, r Request, pools []string) (Status, error) {
	now := time.Now().UTC()
	if d.state.Token == "" {
		d.state = Status{Installed: true, Fetch: true, Running: true, Version: "26 · 演示", Sources: slices.Clone(defaults), Locked: len(defaults), Token: secure.Random(16), Images: []Image{{ID: "sha256:" + secure.Digest("demo"), Tags: []string{"zslm/lab:1"}, Bytes: 44040192, Created: now.Unix()}}}
	}
	s := d.state
	s.Pools = pools
	if !r.narrowed(action) || action != "" && !secure.Same(s.Token, token) {
		return Status{}, ErrChanged
	}
	switch action {
	case "":
		return s, nil
	case "sources":
		list, e := registries(r.Sources)
		if e != nil {
			return Status{}, e
		}
		s.Sources = list
	case "pull":
		ref, e := r.reference(s.Sources)
		if e != nil {
			return Status{}, e
		}
		id := "sha256:" + secure.Digest(ref)
		if !slices.ContainsFunc(s.Images, func(v Image) bool { return v.ID == id }) {
			s.Images = append(s.Images, Image{ID: id, Tags: []string{ref}, Bytes: 12582912, Created: now.Unix()})
		}
		s.Jobs = []Progress{{ID: secure.Random(12), Ref: ref, Bytes: 12582912, Stage: "done", Started: now, Finished: now}}
	case "inspect":
		s.Details = &Details{OS: "linux", Arch: "amd64", Ports: []string{"8080/tcp"}}
		return s, nil
	case "remove-image":
		i := slices.IndexFunc(s.Images, func(v Image) bool { return v.ID == r.ID && !v.InUse })
		if i < 0 {
			return Status{}, ErrChanged
		}
		s.Images = slices.Delete(s.Images, i, i+1)
	case "create":
		spec := *r.Create
		if err := spec.validate([]int{22, 80, 443, 8443}); err != nil {
			return Status{}, err
		}
		if slices.ContainsFunc(s.Containers, func(c Container) bool { return c.Name == spec.Name }) || !slices.ContainsFunc(s.Images, func(v Image) bool { return v.ID == spec.Image }) {
			return Status{}, ErrChanged
		}
		s.Volumes = slices.Clone(s.Volumes)
		for _, m := range spec.Mounts {
			i := slices.IndexFunc(s.Volumes, func(v Volume) bool { return v.Pool == m.Pool && v.Name == m.Name })
			if !slices.Contains(pools, m.Pool) || i < 0 && m.ReadOnly || i >= 0 && (s.Volumes[i].InUse != "" || s.Volumes[i].UID != spec.UID) {
				return Status{}, errors.New("请检查卷归属和挂载状态")
			}
			if i < 0 {
				s.Volumes = append(s.Volumes, Volume{Pool: m.Pool, Name: m.Name, UID: spec.UID})
				i = len(s.Volumes) - 1
			}
			s.Volumes[i].InUse = spec.Name
		}
		s.Containers = append(s.Containers, Container{ID: secure.Random(32), Name: spec.Name, Image: spec.Image, State: "created", Managed: true, CPU: spec.CPU, Memory: spec.Memory, Network: spec.Network, Ports: spec.Ports, Mounts: spec.Mounts})
	case "purge":
		i := slices.IndexFunc(s.Volumes, func(v Volume) bool { return v.Pool+"/"+v.Name == r.ID && v.InUse == "" })
		if i < 0 {
			return Status{}, ErrChanged
		}
		s.Volumes = slices.Delete(s.Volumes, i, i+1)
	default:
		i := slices.IndexFunc(s.Containers, func(v Container) bool { return v.ID == r.ID })
		if i < 0 {
			return Status{}, ErrChanged
		}
		switch action {
		case "start", "restart", "unpause":
			s.Containers[i].State = "running"
		case "pause":
			s.Containers[i].State = "paused"
		case "stop":
			s.Containers[i].State = "exited"
		case "auto-on", "auto-off":
			s.Containers[i].Auto = action == "auto-on"
		case "stats":
			if s.Containers[i].State != "running" {
				return Status{}, ErrChanged
			}
			s.Usage = &Usage{At: now, CPU: 12.4, CPUKnown: true, Used: 13 << 20, Limit: uint64(s.Containers[i].Memory) << 20, PIDs: 2, Received: 2357, Sent: 853}
			return s, nil
		case "logs":
			s.Logs = "演示容器 · " + s.Containers[i].Name + " · " + s.Containers[i].State
			return s, nil
		case "remove":
			if s.Containers[i].State == "running" || s.Containers[i].State == "paused" {
				return Status{}, ErrChanged
			}
			for j := range s.Volumes {
				if s.Volumes[j].InUse == s.Containers[i].Name {
					s.Volumes[j].InUse = ""
				}
			}
			s.Containers = slices.Delete(s.Containers, i, i+1)
		default:
			return Status{}, errBad
		}
	}
	for i := range s.Images {
		s.Images[i].InUse = slices.ContainsFunc(s.Containers, func(c Container) bool { return c.Image == s.Images[i].ID })
	}
	s.Token = secure.Random(16)
	d.state = s
	return s, nil
}
