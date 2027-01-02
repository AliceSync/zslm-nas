// Command zslm-nas runs separate web, host, maintenance and sandbox processes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/internal/addon"
	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/docker"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/plugin"
	"github.com/AliceSync/zslm-nas/internal/ports"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sftp"
	"github.com/AliceSync/zslm-nas/internal/version"
	"github.com/AliceSync/zslm-nas/internal/web"
)

const state = "/var/lib/zslm-nas"

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)
	if e := run(os.Args[1:]); e != nil {
		log.Print(e)
		os.Exit(1)
	}
}
func run(args []string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(args) == 3 && args[0] == "sftp-key" || len(args) == 2 && args[0] == "-c" && args[1] == "zslm-sftp" {
		account := sftp.Login
		if args[0] == "sftp-key" {
			account = sftp.KeyAccount
		}
		uid, _, err := ids(account)
		webID, _, webErr := ids("zslm-nas")
		if err != nil || webErr != nil || uid == webID || uid != os.Geteuid() {
			return os.ErrPermission
		}
		if account == sftp.KeyAccount {
			return sftp.Key(ctx, webID, args[1], args[2], os.Stdout)
		}
		return sftp.Session(ctx, webID)
	}
	usage := func() error {
		return errors.New("用法: zslm-nas demo [-listen 127.0.0.1:9080] | serve | agent | display | link | net-service | autotask | network-reset | firewall-restore | worker ID | maintain {daily|manual} | fs-maintain POOL | trust-release FINGERPRINT | revoke-release | install-program ID | version")
	}
	if len(args) == 0 {
		return usage()
	}
	if len(args) != 1 && args[0] != "trust-release" && args[0] != "install-program" && args[0] != "fs-maintain" && args[0] != "maintain" && args[0] != "worker" && args[0] != "demo" && args[0] != "serve" {
		return usage()
	}
	switch args[0] {
	case "version":
		b := version.Current()
		fmt.Println("zslm-nas", version.Number, "build", b.ID)
		fmt.Println("revision", b.Revision)
		if b.At != "" {
			fmt.Println("build UTC", b.At, "source", b.Source)
		}
		fmt.Println(b.Go, b.Target)
		return nil
	case "trust-release":
		if len(args) != 2 {
			return usage()
		}
		if err := appliance.TrustRelease(os.Stdin, args[1]); err != nil {
			return err
		}
		fmt.Println("已固定发布公钥", args[1])
		return nil
	case "revoke-release":
		if err := appliance.RevokeRelease(); err != nil {
			return err
		}
		fmt.Println("已取消对发布公钥的信任")
		return nil
	case "install-program":
		if len(args) != 2 {
			return usage()
		}
		return appliance.New().InstallProgram(args[1])
	case "fs-maintain":
		if len(args) != 2 || os.Geteuid() != 0 {
			return usage()
		}
		uid, gid, e := ids("zslm-nas")
		if e != nil {
			return e
		}
		return host.NewMachine(uid, gid).MaintainFilesystem(args[1])
	case "maintain":
		if len(args) != 2 {
			return usage()
		}
		return appliance.New().Maintain(ctx, args[1])
	case "docker-copy":
		uid, _, e := ids(docker.Account)
		if e != nil || uid != os.Geteuid() {
			return os.ErrPermission
		}
		return docker.CopyWorker(ctx)
	case "autotask":
		uid, _, e := ids(addon.Account)
		webID, _, we := ids("zslm-nas")
		if e != nil || we != nil || webID == uid || uid != os.Geteuid() {
			return os.ErrPermission
		}
		return addon.Run(ctx, webID)
	case "net-service":
		uid, _, e := ids("zslm-nas-net")
		if e != nil || uid != os.Geteuid() {
			return os.ErrPermission
		}
		return netcfg.ServeLocal(ctx)
	case "exports-clean":
		return host.ReleaseExportRoots(ctx)
	case "firewall-restore":
		uid, _, e := ids("zslm-nas")
		if e != nil || uid == 0 || os.Geteuid() != uid {
			return errors.New("请在本机使用 sudo -u zslm-nas /usr/bin/zslm-nas firewall-restore")
		}
		_, e = host.NewClient(host.Socket).Do(ctx, host.Request{Op: "firewall", Action: "recover"})
		return e
	case "network-reset":
		return appliance.New().ResetNetwork()
	case "link":
		uid, _, e := ids("zslm-nas-link")
		webID, _, we := ids("zslm-nas")
		if e != nil || we != nil || webID == uid || uid != os.Geteuid() {
			return os.ErrPermission
		}
		return link.Run(ctx, link.StateDir, link.ControlPath, link.Socket{Path: link.IngressPath, UID: webID})
	case "display", "display-once":
		if os.Geteuid() != 0 || !appliance.Enabled() {
			return os.ErrPermission
		}
		return host.Display(ctx, state, args[0] == "display-once")
	case "agent":
		return agent(ctx)
	case "worker":
		if os.Geteuid() == 0 || len(args) != 2 {
			return usage()
		}
		return plugin.Run(ctx, args[1], "/broker/broker.sock")
	case "demo", "serve":
		return frontend(ctx, args[0] == "demo", args[1:])
	default:
		return usage()
	}
}

func ids(name string) (int, int, error) {
	u, e := user.Lookup(name)
	if e != nil {
		return 0, 0, e
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	if e1 != nil || e2 != nil || uid <= 0 || gid <= 0 {
		return 0, 0, errors.New("无效的系统服务身份")
	}
	return uid, gid, nil
}

func agent(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("主机代理需要 systemd 特权单元")
	}
	uid, gid, e := ids("zslm-nas")
	if e != nil {
		return e
	}
	m := host.NewMachine(uid, gid)
	srv, l, e := local.Listen(host.Socket, gid, 0660, host.Handler(m, uid))
	if e != nil {
		return e
	}
	m.Restore(ctx)
	stopped := make(chan struct{})
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 31*time.Minute)
		defer cancel()
		srv.Shutdown(shutdown)
		close(stopped)
	}()
	e = srv.Serve(l)
	if errors.Is(e, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return e
}

func frontend(ctx context.Context, demo bool, args []string) error {
	set := flag.NewFlagSet("web", flag.ContinueOnError)
	addr := ""
	if demo {
		addr = "127.0.0.1:9080"
	}
	listen := set.String("listen", addr, "管理监听地址")
	cert, key := "", ""
	if !demo {
		set.StringVar(&cert, "cert", "", "自备证书链")
		set.StringVar(&key, "key", "", "自备私钥")
	}
	if e := set.Parse(args); e != nil {
		return e
	}
	if set.NArg() != 0 {
		return errors.New("多余参数")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cfg := web.Config{Demo: demo, Managed: demo || appliance.Enabled(), Workers: map[string]int{}}
	socket := plugin.Socket
	mode := os.FileMode(0666)
	if demo {
		h, _, e := net.SplitHostPort(*listen)
		if e != nil || h != "127.0.0.1" && h != "::1" {
			return errors.New("演示仅限 127.0.0.1 或 [::1]")
		}
		tmp, e := os.MkdirTemp("", "zslm-nas-demo-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(tmp)
		cfg.Dir = filepath.Join(tmp, "state")
		cfg.Volumes = filepath.Join(tmp, "volumes")
		cfg.Host = host.NewDemo(cfg.Volumes)
		socket = filepath.Join(tmp, "demo.sock")
		mode = 0600
		for _, id := range plugin.IDs {
			cfg.Workers[id] = os.Getuid()
		}
	} else {
		uid, _, e := ids("zslm-nas")
		if e != nil || uid != os.Geteuid() {
			return errors.New("网页服务必须使用独立 zslm-nas 身份运行")
		}
		cfg.Dir = state
		cfg.Volumes = "/srv/zslm-nas"
		cfg.VolumeIdentity = local.Registry(local.RuntimeDir).Identity
		cfg.VolumeRevision = local.Registry(local.RuntimeDir).Revision
		cfg.Host = host.NewClient(host.Socket)
		peers(&cfg, uid, ids)
	}
	lock, e := os.Open(cfg.Dir)
	if demo && errors.Is(e, os.ErrNotExist) {
		if e = os.MkdirAll(cfg.Dir, 0700); e == nil {
			lock, e = os.Open(cfg.Dir)
		}
	}
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("状态目录已被其他进程使用")
	}
	if !demo {
		cfg.TLS, e = secure.NewWebTLS(state, cert, key)
		if e != nil {
			return e
		}
		if *listen == "" {
			cfg.Ports = ports.New(state, cfg.TLS)
		}
		log.Print("TLS 证书 SHA-256 ", cfg.TLS.Status().Fingerprint)
		go cfg.TLS.Watch(ctx)
	}
	app, e := web.New(cfg)
	if e != nil {
		return e
	}
	defer app.Close()
	errch := make(chan error, 1)
	defer cancel()
	if app.Broker() != nil {
		broker, listener, err := local.Listen(socket, -1, mode, app.Broker())
		if err != nil {
			app.WorkerFailure(err)
		} else {
			defer broker.Close()
			go func() {
				if err := broker.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
					app.WorkerFailure(err)
				}
			}()
			if !demo {
				go app.Broker().Restore(ctx)
			}
		}
	}
	if cfg.Ports != nil {
		if err := cfg.Ports.Start(app); err != nil {
			return err
		}
		defer cfg.Ports.Close()
		log.Printf("HTTPS 管理端 :%d", cfg.Ports.Status().Port)
		if cfg.Managed {
			go publishLogin(ctx, cfg.TLS, func() int { return cfg.Ports.Status().Port }, app.ConsoleName, cfg.Ports.Changed(), app.SyncListeners)
		}
		select {
		case <-ctx.Done():
		case e = <-cfg.Ports.Errors():
		}
	} else {
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		defer l.Close()
		server := &http.Server{Handler: app, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10}
		if demo {
			for _, id := range plugin.IDs {
				go plugin.Run(ctx, id, socket)
			}
			log.Printf("演示 http://%s/ · 仅回环地址，退出时清理临时数据", l.Addr())
			go func() { errch <- server.Serve(l) }()
		} else {
			server.TLSConfig = cfg.TLS.Config()
			log.Printf("HTTPS 固定监听 %s", l.Addr())
			go func() { errch <- server.ServeTLS(l, "", "") }()
			if cfg.Managed {
				go publishLogin(ctx, cfg.TLS, func() int { return l.Addr().(*net.TCPAddr).Port }, app.ConsoleName, nil, app.SyncListeners)
			}
		}
		select {
		case <-ctx.Done():
		case e = <-errch:
		}
		cancel()
		closed, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		if err := server.Shutdown(closed); err != nil {
			server.Close()
		}
	}
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
