package shop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/gnapp"
	app "github.com/AliceSync/zslm-nas/gnapp/v2"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func (m *Manager) version(b Build) string {
	return filepath.Join(m.base, b.Manifest.ID, "versions", b.Digest)
}
func (m *Manager) jail(b Build) string { return filepath.Join(m.version(b), "root") }
func ordinary(file string, limit int, perms os.FileMode) ([]byte, error) {
	f, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != perms || st.Size() > int64(limit) || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, ErrState
	}
	p, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || int64(len(p)) != st.Size() {
		return nil, ErrState
	}
	return p, nil
}
func (m *Manager) verify(b Build) error {
	if !app.ID(b.Manifest.ID) || !secure.Hex(b.Digest, 32) {
		return ErrState
	}
	header, e := ordinary(filepath.Join(m.version(b), "signature"), app.MaxManifest+128, 0600)
	if e != nil {
		return ErrState
	}
	program, e := ordinary(filepath.Join(m.jail(b), "app"), app.MaxProgram, 0555)
	if e != nil {
		return ErrState
	}
	payload := append(header, program...)
	if gnapp.Hash(payload) != b.Digest {
		return ErrState
	}
	mf, _, e := app.Verify(payload)
	a, _ := json.Marshal(b.Manifest)
	c, _ := json.Marshal(mf)
	if e != nil || !bytes.Equal(a, c) {
		return ErrState
	}
	return nil
}
func syncDir(file string) error {
	f, e := os.Open(file)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func room(dir string, n int64) error {
	space, e := appliance.SystemVolume(dir)
	if e != nil || space.Available < n {
		return ErrLimit
	}
	return nil
}
func (m *Manager) isolate(b Build, raw []byte) error {
	mf, program, e := app.Verify(raw)
	if e != nil || mf.ID != b.Manifest.ID || gnapp.Hash(raw) != b.Digest {
		return app.ErrPackage
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return gnapp.ErrPlatform
	}
	allocation, e := appliance.LockAllocation(filepath.Dir(m.base))
	if e != nil {
		return e
	}
	defer allocation.Close()
	if e = room(m.base, int64(len(raw))+(2<<20)); e != nil {
		return e
	}
	dir := filepath.Dir(m.version(b))
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	staging, e := os.MkdirTemp(dir, ".trial-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(staging)
	root := filepath.Join(staging, "root")
	if e = os.Mkdir(root, 0755); e != nil {
		return e
	}
	for _, n := range []string{"dev", "proc", "sys", "etc", "run", "tmp", "var", "home"} {
		if e = os.Mkdir(filepath.Join(root, n), 0755); e != nil {
			return e
		}
	}
	if e = secure.CreateOnce(filepath.Join(staging, "signature"), raw[:len(raw)-len(program)]); e != nil {
		return e
	}
	if e = secure.CreateOnce(filepath.Join(root, "app"), program); e != nil {
		return e
	}
	if e = os.Chmod(filepath.Join(root, "app"), 0555); e != nil {
		return e
	}
	if e = syncDir(root); e != nil {
		return e
	}
	if e = syncDir(staging); e != nil {
		return e
	}
	if e = os.Rename(staging, m.version(b)); e != nil {
		return e
	}
	if e = syncDir(dir); e != nil {
		return e
	}
	return m.verify(b)
}

func unitFlags(root string, r app.Resources) []string {
	return []string{
		"DynamicUser=yes", "RootDirectory=" + root, "WorkingDirectory=/", "UMask=0077",
		"PrivateNetwork=yes", "PrivateDevices=yes", "DevicePolicy=closed", "PrivateIPC=yes",
		"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=",
		"ProtectClock=yes", "ProtectSystem=strict", "ProtectHome=yes", "ProtectHostname=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"PrivateMounts=yes", "ProtectProc=invisible", "ProcSubset=pid", "InaccessiblePaths=-/proc -/sys -/run/host -/etc/machine-id",
		"RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes", "RestrictSUIDSGID=yes", "RestrictRealtime=yes",
		"SystemCallArchitectures=native", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
		"NoExecPaths=/", "ExecPaths=/app", "LimitCORE=0", "LimitFSIZE=0", "LimitNOFILE=32",
		"SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources @mount @reboot @swap @module @raw-io @debug @network-io @chown",
		"SystemCallErrorNumber=EPERM", "RuntimeMaxSec=12s", "TimeoutStopSec=2s", "KillMode=control-group",
		fmt.Sprintf("MemoryMax=%dM", r.MemoryMiB), "MemorySwapMax=0", fmt.Sprintf("TasksMax=%d", r.Tasks), fmt.Sprintf("CPUQuota=%d%%", r.CPUPercent),
		"Environment=GNAPP_ABI=" + app.Entry + " GOMAXPROCS=2", "UnsetEnvironment=HTTP_PROXY HTTPS_PROXY http_proxy https_proxy all_proxy ALL_PROXY no_proxy NO_PROXY",
	}
}

type limited struct {
	b      bytes.Buffer
	cancel context.CancelFunc
}

func (w *limited) Write(b []byte) (int, error) {
	if w.b.Len()+len(b) > app.MaxMessage {
		w.cancel()
		return 0, app.ErrMessage
	}
	return w.b.Write(b)
}
func isolated(ctx context.Context, root string, b Build, r app.Request) (app.Page, error) {
	if !b.Manifest.Valid() || !r.Valid() || os.Geteuid() != 0 || !filepath.IsAbs(root) || strings.ContainsAny(root, "%:\t \n") {
		return app.Page{}, ErrRuntime
	}
	info, e := json.Marshal(r)
	if e != nil || len(info) > app.MaxMessage {
		return app.Page{}, app.ErrMessage
	}
	scope, stop := context.WithTimeout(ctx, 16*time.Second)
	defer stop()
	unit := "zslm-app-" + secure.Random(8) + ".service"
	args := []string{"--quiet", "--pipe", "--wait", "--collect", "--service-type=exec", "--unit=" + unit}
	for _, v := range unitFlags(root, b.Manifest.Resources) {
		args = append(args, "--property="+v)
	}
	args = append(args, "--", "/app")
	cmd := exec.CommandContext(scope, "/usr/bin/systemd-run", args...)
	cmd.Env = []string{"LANG=C", "PATH=/usr/sbin:/usr/bin"}
	cmd.Stdin = bytes.NewReader(info)
	out := limited{cancel: stop}
	cmd.Stdout = &out
	// Neither program stderr nor values supplied by the application enter
	// the journal. The transient unit and failure category suffice for support.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if scope.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
			tx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			_ = exec.CommandContext(tx, "/usr/bin/systemctl", "stop", unit).Run()
			cancel()
		}
		log.Printf("GNAPP application=%s unit=%s failed (%T)", b.Manifest.ID, unit, err)
		return app.Page{}, ErrRuntime
	}
	return app.DecodePage(out.b.Bytes())
}
func (m *Manager) invoke(ctx context.Context, b Build, r app.Request) (app.Page, error) {
	if e := m.verify(b); e != nil {
		return app.Page{}, e
	}
	if !r.Valid() || len(r.Config) > b.Manifest.Resources.ConfigKiB*1024 {
		return app.Page{}, ErrLimit
	}
	pg, e := m.run(ctx, m.jail(b), b, r)
	if e != nil {
		return app.Page{}, e
	}
	if !pg.Valid() || len(pg.Config) > b.Manifest.Resources.ConfigKiB*1024 {
		return app.Page{}, app.ErrMessage
	}
	return pg, nil
}
func (m *Manager) check(ctx context.Context, b Build) error {
	p, e := m.invoke(ctx, b, app.Request{Action: "health"})
	if e != nil {
		return e
	}
	if p.Title != "ready" || p.Network != nil || p.Notify || p.Save || p.Write != nil {
		return ErrRuntime
	}
	return nil
}
