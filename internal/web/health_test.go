package web

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/plugin"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func TestNotices(t *testing.T) {
	now := time.Now()
	vols := []vault.Entry{{Name: "local", Total: 8 << 30, Free: 4 << 30}, {Name: "bay", Total: 8 << 30, Free: 4 << 30}}
	volume := host.Volume{Name: "bay", Stage: "ready", UUID: "a", Mounted: true, Level: "1", Disks: make([]host.Disk, 2)}
	good := host.Array{UUID: "a", State: "clean", Level: "raid1", Disks: []string{"sdb", "sdc"}, Size: 8 << 30}
	probe := func(want string, v host.Volume, arrays ...host.Array) {
		t.Helper()
		rows := assess(host.Reply{Arrays: arrays, Volumes: []host.Volume{v}}, false, vols, nil, now, time.Time{}, false)
		if want == "" && len(rows) == 0 {
			return
		}
		if want == "" || len(rows) != 1 || !strings.Contains(rows[0].Title, want) || rows[0].App != "storage" {
			t.Fatalf("want %q got %+v", want, rows)
		}
	}
	probe("", volume, good)
	waiting := good
	waiting.State = "write-pending"
	probe("", volume, waiting)
	waiting.Degraded = 1
	probe("已降级", volume, waiting)
	starting := volume
	starting.Stage, starting.Mounted = "syncing", false
	build := good
	build.Sync = "resync"
	probe("初次同步", starting, build)
	build.Degraded = 1
	probe("已降级", starting, build)
	starting.Level, build.Level, build.Sync = "5", "raid5", "recover"
	starting.Disks = make([]host.Disk, 3)
	build.Disks = []string{"sdb", "sdc", "sdd"}
	probe("初次同步", starting, build)
	build.Disks = build.Disks[:2]
	probe("已降级", starting, build)
	probe("未组装", volume)
	probe("身份冲突", volume, good, good)
	bad := good
	bad.Degraded = 1
	bad.Disks = bad.Disks[:1]
	probe("已降级", volume, bad)
	volume.Mounted = false
	probe("已降级", volume, bad)
	bad.Degraded = -1
	probe("状态异常", volume, bad)
	probe("尚未就绪", volume, good)
	volume.IdentityIssue = "hardware"
	probe("身份不匹配", volume, good)
	volume.IdentityIssue = ""
	volume.Stage = "creating"
	probe("初始化未完成", volume)
	vols[0].Free = 750 << 20
	vols[1].Free = vault.MinReserve
	rows := assess(host.Reply{}, true, vols, []plugin.Status{{ID: "dedup", Status: "error"}, {ID: "verify", Status: "idle", Last: &plugin.Report{Alerts: 1}}}, now, now.Add(24*time.Hour), false)
	if len(rows) != 6 || rows[0].Level != "red" || rows[1].Level != "red" || rows[2].Level != "orange" || rows[3].Tab != "dedup" || rows[4].Tab != "verify" || rows[5].App != "system" || rows[5].Tab != "access" {
		t.Fatal(rows)
	}
	if got := assess(host.Reply{}, false, vols, nil, now, now.Add(31*24*time.Hour), true); len(got) != 0 {
		t.Fatal(got)
	}
}

type probeHost struct {
	host.API
	calls int
}

func (h *probeHost) Do(_ context.Context, r host.Request) (host.Reply, error) {
	h.calls++
	if r.Op != "health" {
		panic(r.Op)
	}
	return host.Reply{}, errors.New("private details")
}
func TestHealthCacheRefresh(t *testing.T) {
	ctx := context.Background()
	c := healthCache{}
	h := &probeHost{}
	for range 3 {
		if _, offline := c.snapshot(ctx, h); !offline {
			t.Fatal("silent failure")
		}
	}
	if h.calls != 1 {
		t.Fatal(h.calls)
	}
	c.invalidate()
	c.snapshot(ctx, h)
	if h.calls != 2 {
		t.Fatal(h.calls)
	}
}
