// Command zslm-nas-server runs an independent non-root HTTPS relay.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/cloud/server"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const usage = "zslm-nas-server {init|serve|info|export-cert|certificate|backup|restore|reset-admin|version} [-state DIR]"

type config struct {
	Listen    string `json:"listen"`
	Name      string `json:"name"`
	Zone      string `json:"zone"`
	Admin     string `json:"admin"`
	AdminName string `json:"adminName"`
}

func bindOK(addr string) bool {
	h, p, e := net.SplitHostPort(addr)
	a, err := netip.ParseAddr(h)
	return e == nil && netcfg.Port(p) && (h == "" || err == nil && a.Zone() == "" && !a.IsMulticast())
}
func (c *config) check() error {
	var err error
	if c.Name, err = protocol.Authority(c.Name); err != nil {
		return err
	}
	if c.AdminName, err = protocol.Authority(c.AdminName); err != nil {
		return err
	}
	c.Zone = strings.ToLower(c.Zone)
	site, _, _ := net.SplitHostPort(c.Name)
	panel, _, _ := net.SplitHostPort(c.AdminName)
	if !netcfg.Name(c.Zone) || len(c.Zone) > 225 || !strings.Contains(c.Zone, ".") || site == panel || c.Zone == site || c.Zone == panel || strings.HasSuffix(site, "."+c.Zone) || strings.HasSuffix(panel, "."+c.Zone) {
		return errors.New("公开页、管理页和设备地址须隔离，请设置独立的访问域名后缀")
	}
	if !bindOK(c.Listen) || !bindOK(c.Admin) || c.Listen == c.Admin {
		return errors.New("请核对公开与管理监听地址")
	}
	return nil
}
func writePair(file, name, certFile, keyFile string, init bool) error {
	h, _, _ := net.SplitHostPort(name)
	var cert, key []byte
	var e error
	if certFile == "" && keyFile == "" {
		cert, key, e = protocol.SelfSigned(false, h)
	} else {
		if _, _, err := secure.Certificate(certFile, keyFile, false); err != nil {
			return err
		}
		if cert, e = os.ReadFile(certFile); e != nil {
			return e
		}
		key, e = os.ReadFile(keyFile)
	}
	if e != nil {
		return e
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil || pair.Leaf == nil || protocol.VerifyLeaf(pair.Leaf, h, false) != nil {
		return errors.New("证书需要匹配配置的名称或 IP，并且处于有效期内")
	}
	data := append(append(cert, '\n'), key...)
	if init {
		return secure.CreateOnce(file, data)
	}
	return secure.Replace(file, data)
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	if args[0] == "version" && len(args) == 1 {
		fmt.Println("zslm-nas-server", protocol.Version)
		return nil
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := f.String("state", "/var/lib/zslm-nas-server", "私有状态目录")
	var cfg config
	var target, cert, key string
	var confirm bool
	switch args[0] {
	case "init":
		f.StringVar(&cfg.Name, "name", "", "公开域名或 IP，非 443 端口须写明")
		f.StringVar(&cfg.Zone, "zone", "", "设备访问域名后缀，不含星号")
		f.StringVar(&cfg.Listen, "listen", ":443", "公网监听地址")
		f.StringVar(&cfg.Admin, "admin", "127.0.0.1:9444", "本机管理监听")
		f.StringVar(&cfg.AdminName, "admin-name", "localhost:9444", "管理页访问地址")
	case "export-cert":
		f.StringVar(&target, "target", "site", "site 或 panel")
	case "certificate":
		f.StringVar(&target, "target", "site", "site 或 panel")
		f.StringVar(&cert, "cert", "", "PEM 证书链")
		f.StringVar(&key, "key", "", "PEM 私钥，权限 0600")
		f.BoolVar(&confirm, "self-signed", false, "生成新的自签名证书")
	case "reset-admin":
		f.BoolVar(&confirm, "confirm", false, "重置管理账户并吊销所有设备凭据")
	case "serve", "backup", "restore", "info":
	default:
		return errors.New(usage)
	}
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 || *dir == "" {
		return errors.New(usage)
	}
	if os.Geteuid() == 0 {
		return errors.New("请以专用非 root 服务账户运行")
	}
	path := filepath.Join(*dir, "config.json")
	sitePath := filepath.Join(*dir, "site.pem")
	adminPath := filepath.Join(*dir, "panel.pem")
	if args[0] == "init" {
		if e := cfg.check(); e != nil {
			return e
		}
		h, _, _ := net.SplitHostPort(cfg.Admin)
		if ip, e := netip.ParseAddr(h); e != nil || !ip.Unmap().IsLoopback() {
			return errors.New("首次设置必须绑定回环地址")
		}
		if e := os.MkdirAll(*dir, 0700); e != nil {
			return e
		}
		st, e := os.Lstat(*dir)
		if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("状态目录须属于服务账户，权限须为 0700")
		}
		for _, file := range []string{path, sitePath, adminPath, filepath.Join(*dir, "token.mac"), filepath.Join(*dir, "server.json"), filepath.Join(*dir, "server.initialized")} {
			if _, e = os.Lstat(file); !os.IsNotExist(e) {
				return errors.New("目录已有配置，拒绝覆盖")
			}
		}
		_, port, _ := net.SplitHostPort(cfg.Name)
		store, e := server.Open(*dir, cfg.Zone, port)
		if e != nil {
			return e
		}
		defer store.Close()
		if e = writePair(sitePath, cfg.Name, "", "", true); e != nil {
			return e
		}
		if e = writePair(adminPath, cfg.AdminName, "", "", true); e != nil {
			return e
		}
		data, _ := json.MarshalIndent(cfg, "", "  ")
		if e = secure.CreateOnce(path, append(data, '\n')); e != nil {
			return e
		}
	} else {
		if e := secure.Load(path, &cfg); e != nil {
			return fmt.Errorf("读取配置失败 %w", e)
		}
		if e := cfg.check(); e != nil {
			return e
		}
	}
	_, port, _ := net.SplitHostPort(cfg.Name)
	switch args[0] {
	case "certificate", "backup", "restore", "reset-admin":
		store, e := server.Open(*dir, cfg.Zone, port)
		if e != nil {
			return e
		}
		defer store.Close()
		switch args[0] {
		case "backup":
			return store.Backup(os.Stdout)
		case "restore":
			return store.RestoreBackup(os.Stdin)
		case "reset-admin":
			if !confirm {
				return errors.New("必须传入 -confirm，此操作将撤销全部设备授权")
			}
			return store.Reset()
		case "certificate":
			file, name := sitePath, cfg.Name
			if target == "panel" {
				file, name = adminPath, cfg.AdminName
			} else if target != "site" {
				return errors.New("证书目标无效")
			}
			if confirm && (cert != "" || key != "") || !confirm && (cert == "" || key == "") {
				return errors.New("请同时指定 -cert 和 -key 或明确选择 -self-signed")
			}
			if e = writePair(file, name, cert, key, false); e != nil {
				return e
			}
		}
	}
	site, sitePin, e := secure.Certificate(sitePath, sitePath, false)
	if e != nil {
		return fmt.Errorf("公开证书 %w", e)
	}
	admin, adminPin, e := secure.Certificate(adminPath, adminPath, false)
	if e != nil {
		return fmt.Errorf("管理证书 %w", e)
	}
	if args[0] == "export-cert" {
		switch target {
		case "site":
		case "panel":
			site = admin
		default:
			return errors.New("证书目标无效")
		}
		return pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: site.Leaf.Raw})
	}
	if args[0] != "serve" {
		fmt.Println("公开页", protocol.URL(cfg.Name), "\nSHA-256", sitePin)
		fmt.Println("管理页", protocol.URL(cfg.AdminName), "\nSHA-256", adminPin)
		fmt.Println("设备域名 *." + cfg.Zone)
		return nil
	}
	relay, e := server.New(*dir, server.Config{Name: cfg.Name, AdminName: cfg.AdminName, Zone: cfg.Zone, Site: site, Panel: admin})
	if e != nil {
		return e
	}
	defer relay.Close()
	public, e := net.Listen("tcp", cfg.Listen)
	if e != nil {
		return fmt.Errorf("公开监听 %w", e)
	}
	defer public.Close()
	management, e := net.Listen("tcp", cfg.Admin)
	if e != nil {
		return fmt.Errorf("管理监听 %w", e)
	}
	defer management.Close()
	log.Print("作死Nas Server ", protocol.Version, " · ", protocol.URL(cfg.Name), " · ", protocol.URL(cfg.AdminName))
	return relay.Serve(ctx, public, management)
}

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx, os.Args[1:]); e != nil {
		log.Print(e)
		os.Exit(1)
	}
}
