package docker

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

const temporary = cache + "/tmp"
const archiveFile = temporary + "/image.tar"

func unit(ctx context.Context, action string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", action, Unit)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LANG=C"}
	cmd.WaitDelay = 3 * time.Second
	return cmd.Run()
}
func endWorker() error {
	ctx, stop := context.WithTimeout(context.Background(), 25*time.Second)
	defer stop()
	return unit(ctx, "stop")
}
func scratch() error {
	if e := os.Mkdir(cache, 0711); e != nil && !os.IsExist(e) {
		return e
	}
	fi, e := os.Lstat(cache)
	if e != nil || !fi.IsDir() || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode().Perm() != 0711 {
		return os.ErrPermission
	}
	if e = endWorker(); e != nil {
		return errors.New("无法确认拉取进程状态")
	}
	return os.RemoveAll(temporary)
}

// Any interrupted transfer is private and never resumed without a new review.
func (m *Manager) CleanInterrupted() {
	if m.enter(context.Background(), 5*time.Second) != nil {
		return
	}
	defer m.leave()
	if _, e := os.Lstat(cache); e == nil {
		_ = scratch()
	}
}

type progress func(string, int64) error

func pull(ctx context.Context, profile netcfg.Profile, r Request, ref string, e engine, update progress) error {
	account, err := user.Lookup(Account)
	if err != nil {
		return errors.New("缺少镜像下载身份")
	}
	uid, x := strconv.Atoi(account.Uid)
	gid, y := strconv.Atoi(account.Gid)
	if x != nil || y != nil || uid <= 0 || uid >= 1000 || gid < 1 {
		return os.ErrPermission
	}
	if err = scratch(); err != nil {
		return err
	}
	free, err := appliance.SystemVolume(cache)
	if err != nil || free.Available < 1<<30 {
		return errors.New("系统盘需有至少 1 GiB 可分配空间，并保留 4 GiB 维护空间")
	}
	if err = os.Mkdir(temporary, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(temporary)
	if err = os.Chown(temporary, uid, gid); err != nil {
		return err
	}
	var cause atomic.Value
	handler := &pullProxy{uid: uid, profile: profile, request: r, slots: make(chan struct{}, 20), fail: func(msg string) { cause.Store(msg) }}
	server, ln, err := local.Listen(pullSocket, gid, 0660, handler)
	if err != nil {
		return errors.New("无法准备拉取通道")
	}
	defer server.Close()
	defer ln.Close()
	go func() {
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cause.Store("下载通道不可用")
		}
	}()
	child, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	result := make(chan error, 1)
	if err = update("fetch", 0); err != nil {
		return err
	}
	go func() { result <- unit(child, "start") }()
	tick := time.NewTicker(900 * time.Millisecond)
	defer tick.Stop()
	var reason error
wait:
	for {
		select {
		case <-child.Done():
			reason = child.Err()
			break wait
		case err = <-result:
			if err != nil {
				reason = errors.New("拉取失败，请核对仓库、标签和证书，详见 zslm-nas-pull 日志")
				if detail, ok := cause.Load().(string); ok {
					reason = errors.New(detail)
				}
			}
			break wait
		case <-tick.C:
			if f, e := os.Lstat(archiveFile); e == nil {
				if err = update("fetch", f.Size()); err != nil {
					reason = err
					break wait
				}
			}
			space, e := appliance.SystemVolume(cache)
			if e != nil || space.Available < 512<<20 {
				reason = errors.New("为保留维护空间已停止下载")
				break wait
			}
		}
	}
	cancel()
	if err = endWorker(); err != nil {
		return errors.New("镜像下载进程未确认结束")
	}
	if reason != nil {
		return reason
	}
	// The download service has exited. Its cache is now exclusively accessible
	// below a root-controlled path, and it cannot restart without our socket.
	_ = server.Close()
	if err = os.Chown(temporary, 0, 0); err != nil {
		return err
	}
	if err = os.Chmod(temporary, 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(archiveFile, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("未收到有效的镜像存档")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1024 || st.Size() > 16<<30 || int(st.Sys().(*syscall.Stat_t).Uid) != uid || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errEndpoint
	}
	size := st.Size()
	if err = update("verify", size); err != nil {
		return err
	}
	space, err := appliance.SystemVolume("/var/lib/docker")
	if err != nil || space.Available < size*2+(256<<20) {
		return errors.New("引擎空间不足，已取消导入并保留系统维护空间")
	}
	if err = auditArchive(ctx, f, ref); err != nil {
		return err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = update("import", size); err != nil {
		return err
	}
	return e.load(ctx, f)
}

// Only a single locally named image from the fixed skopeo command may be
// handed to the engine. The worker cannot choose other tags or host paths.
func auditArchive(ctx context.Context, f io.Reader, ref string) error {
	tr := tar.NewReader(f)
	manifest := false
	seen := map[string]bool{}
	var cfg string
	var layers []string
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(seen) > 2048 {
			return errors.New("镜像存档损坏或层数超出上限")
		}
		n := strings.TrimSuffix(hdr.Name, "/")
		if n == "" || n == "." || n == ".." || strings.HasPrefix(n, "../") || strings.HasPrefix(n, "/") || path.Clean(n) != n || len(n) > 300 || seen[n] {
			return errors.New("镜像存档路径无效")
		}
		seen[n] = true
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		// Legacy layout links emitted by the docker-archive transport point
		// to uncompressed SHA256-named layers in the top directory.
		if hdr.Typeflag == tar.TypeSymlink && strings.HasSuffix(n, "/layer.tar") && strings.Count(n, "/") == 1 && validID.MatchString(path.Dir(n)) && strings.HasPrefix(hdr.Linkname, "../") && strings.HasSuffix(hdr.Linkname, ".tar") && validID.MatchString(strings.TrimSuffix(strings.TrimPrefix(hdr.Linkname, "../"), ".tar")) {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return errors.New("镜像存档包含不支持的文件类型")
		}
		if n == "manifest.json" {
			var data []struct {
				Config           string
				RepoTags, Layers []string
			}
			if hdr.Size > 2<<20 || json.NewDecoder(tr).Decode(&data) != nil || len(data) != 1 || len(data[0].RepoTags) != 1 {
				return errors.New("仅支持单镜像存档")
			}
			got := data[0].RepoTags[0]
			if got != ref && got != strings.TrimPrefix(ref, "docker.io/") && got != strings.TrimPrefix(ref, "docker.io/library/") {
				return fmt.Errorf("镜像标签与目标 %s 不符", ref)
			}
			cfg, layers = data[0].Config, data[0].Layers
			manifest = true
		}
	}
	if !manifest || !seen[cfg] || len(layers) > 256 {
		return errors.New("镜像清单不完整")
	}
	for _, n := range layers {
		if !seen[n] {
			return errors.New("缺少镜像层")
		}
	}
	return nil
}
