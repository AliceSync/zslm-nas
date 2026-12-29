package host

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
)

var services = []string{"ssh.service", "smbd.service", "nmbd.service", "nfs-server.service", "cron.service", "smartmontools.service", "systemd-timesyncd.service", "libvirtd.service"}
var actions = []string{"start", "stop", "restart", "enable", "disable"}

func parseServices(raw string) []Service {
	out := []Service{}
	for _, part := range strings.Split(strings.TrimSpace(raw), "\n\n") {
		m := map[string]string{}
		for _, line := range strings.Split(part, "\n") {
			k, v, _ := strings.Cut(line, "=")
			m[k] = v
		}
		if m["Id"] == "" {
			continue
		}
		out = append(out, Service{Name: m["Id"], Description: m["Description"], Active: m["ActiveState"], Enabled: m["UnitFileState"], Load: m["LoadState"]})
	}
	return out
}

func manage(ctx context.Context, r runner, v Request) (Reply, error) {
	var result Reply
	if v.Op == "services" {
		args := []string{"show", "--no-pager", "--property=Id,Description,ActiveState,UnitFileState,LoadState"}
		data, e := r.run(ctx, 10*time.Second, nil, systemctl, append(args, services...)...)
		result.Services = parseServices(string(data))
		if len(result.Services) > 0 {
			return result, nil
		}
		return result, e
	}
	if v.Op == "plugin" {
		if !model.Plugin(v.Name) || !slices.Contains([]string{"start", "stop", "restart", "status"}, v.Action) {
			return result, errors.New("未许可的插件操作")
		}
		unit := "zslm-nas-plugin@" + v.Name + ".service"
		if v.Action == "status" {
			raw, e := r.run(ctx, 10*time.Second, nil, systemctl, "show", "--property=ActiveState", "--value", unit)
			return Reply{Text: strings.TrimSpace(string(raw))}, e
		}
		_, e := r.run(ctx, 35*time.Second, nil, systemctl, v.Action, unit)
		return result, e
	}
	if !slices.Contains(services, v.Name) {
		return result, errors.New("不允许管理此服务")
	}
	if v.Op == "logs" {
		b, e := r.run(ctx, 10*time.Second, nil, journalctl, "--no-pager", "--quiet", "-n", "100", "--output=short-iso", "--unit", v.Name)
		return Reply{Text: string(b)}, e
	}
	if v.Op != "service" || !slices.Contains(actions, v.Action) {
		return result, errors.New("不允许的服务操作")
	}
	_, e := r.run(ctx, 75*time.Second, nil, systemctl, v.Action, v.Name)
	return result, e
}
