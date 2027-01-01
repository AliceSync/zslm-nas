package addon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/local"
)

const taskRoot = "/state/private"

func checkVolume() error {
	var disk, root syscall.Stat_t
	var fs syscall.Statfs_t
	if syscall.Lstat("/state", &disk) != nil || syscall.Stat("/", &root) != nil || disk.Dev == root.Dev ||
		disk.Mode&syscall.S_IFMT != syscall.S_IFDIR || disk.Uid != uint32(os.Geteuid()) ||
		syscall.Statfs("/state", &fs) != nil || fs.Type != 0xef53 || fs.Bsize < 1 || fs.Blocks > uint64(Quota)/uint64(fs.Bsize) ||
		fs.Flags&14 != 14 { // ST_NOSUID | ST_NODEV | ST_NOEXEC
		return errors.New("AutoTask 专用数据盘挂载或权限异常")
	}
	if err := os.Mkdir(taskRoot, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	d, e := os.Lstat(taskRoot)
	if e != nil || !d.IsDir() || d.Mode().Perm() != 0700 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return os.ErrPermission
	}
	return checkPolicy(filepath.Join(taskRoot, "state.json"))
}

// v2.2.0-rc.1 persists privileges in state.json. Do not start a scheduler
// with imported or unexpectedly widened permissions, even after a restart.
func checkPolicy(file string) error {
	f, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 64<<20 {
		return os.ErrPermission
	}
	var state struct {
		Version     int
		Permissions struct{ Exec, Private, LocalProxy, UTLS bool }
	}
	dec := json.NewDecoder(io.LimitReader(f, 64<<20))
	if dec.Decode(&state) != nil || dec.Decode(new(any)) != io.EOF || state.Version != 4 || state.Permissions.Exec || state.Permissions.Private || state.Permissions.LocalProxy && !privateNetwork() || state.Permissions.UTLS {
		return errors.New("AutoTask 私有状态异常或包含不允许的运行权限，已保留原件并阻止启动")
	}
	return nil
}

// Consume the one-time startup link over an anonymous pipe. Neither the
// child output, the bearer nor any upstream response enters the journal.
func readEndpoint(r io.Reader) *provider {
	s := bufio.NewScanner(io.LimitReader(r, 4096))
	for s.Scan() {
		tail, ok := strings.CutPrefix(s.Text(), "http://127.0.0.1:")
		if !ok {
			continue
		}
		raw, key, ok := strings.Cut(tail, "/#login=")
		n, e := strconv.Atoi(raw)
		if !ok || e != nil || n < 1024 || n > 65535 || raw != strconv.Itoa(n) || len(key) != 52 || !recordID.MatchString(key[:26]) || !recordID.MatchString(key[26:]) {
			return nil
		}
		return newProvider("127.0.0.1:"+raw, key)
	}
	return nil
}
func ready() error {
	name := os.Getenv("NOTIFY_SOCKET")
	if !strings.HasPrefix(name, "/") && !strings.HasPrefix(name, "@") {
		return os.ErrInvalid
	}
	c, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Net: "unixgram", Name: name})
	if e != nil {
		return e
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_, e = c.Write([]byte("READY=1"))
	return e
}

func Run(ctx context.Context, webUID int) error {
	if os.Geteuid() <= 0 || webUID <= 0 || os.Geteuid() == webUID || os.Getenv("NOTIFY_SOCKET") == "" {
		return os.ErrPermission
	}
	rel, err := Inspect("/autotask")
	if err != nil {
		return ErrDigest
	}
	if err = checkVolume(); err != nil {
		return err
	}
	run, stop := context.WithCancel(ctx)
	defer stop()
	bridge := connector{uid: webUID, version: rel.BinarySHA256, socket: isolatedGate}
	closeBridge, e := bridge.listen(run, stop)
	if e != nil {
		return errors.New("AutoTask 未能建立隔离网络，请检查命名空间和回环服务")
	}
	defer closeBridge()
	cmd := exec.CommandContext(run, "/autotask", "-allow-local-proxy", "-listen", "127.0.0.1:0", "-data", taskRoot)
	cmd.Dir = taskRoot
	cmd.Env = []string{"HOME=" + taskRoot, "TMPDIR=" + taskRoot, "LANG=C.UTF-8", "GOMEMLIMIT=196MiB", "GOMAXPROCS=2"}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = startChild(cmd); e != nil {
		return errors.New("无法启动已核对的 AutoTask 程序")
	}
	result := make(chan *provider, 1)
	go func() {
		result <- readEndpoint(pipe)
		_, _ = io.Copy(io.Discard, pipe)
	}()
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { stop(); <-done }()
	startup, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var p *provider
	select {
	case p = <-result:
	case <-startup.Done():
	}
	if p == nil {
		return errors.New("AutoTask 未就绪，请核对数据盘、已保存配置和服务限制")
	}
	defer p.client.CloseIdleConnections()
	bundle, e := p.assets(startup, rel)
	if e != nil {
		return e
	}
	state, e := p.call(startup, Request{Method: "GET", Path: "/api/state"})
	if e != nil || state.Status != 200 {
		return errors.New("AutoTask 内部身份验证未通过")
	}
	var snap struct {
		Version      string
		Capabilities *struct{ Exec, Private, LocalProxy, UTLS bool }
	}
	if json.Unmarshal(state.Body, &snap) != nil || snap.Version != rel.Version || snap.Capabilities == nil || snap.Capabilities.Exec || snap.Capabilities.Private || !snap.Capabilities.LocalProxy || snap.Capabilities.UTLS {
		return errors.New("AutoTask 实际版本或权限超出允许范围")
	}
	if e = p.ensureRoute(startup, state.Body); e != nil {
		return errors.New("无法应用 AutoTask 受控出口配置")
	}
	cancel()
	srv, l, e := local.Listen(Socket, -1, 0666, p.handler(webUID, bundle))
	if e != nil {
		return e
	}
	defer l.Close()
	defer srv.Close()
	srv.ReadTimeout = 35 * time.Second
	srv.WriteTimeout = 140 * time.Second
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()
	if e = ready(); e != nil {
		return e
	}
	select {
	case <-ctx.Done():
		return nil
	case <-done:
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("AutoTask 进程意外退出，请查看服务与数据盘状态")
	case e = <-failed:
		return e
	}
}
