// Command relay runs a disposable, loopback-only lab for tests/relay.mjs.
// It is never shipped in the NAS or server binaries. The host is simulated.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/link"
	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/cloud/server"
	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/web"
)

func listener(name string) (net.Listener, string, tls.Certificate) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		panic(e)
	}
	cert, key, e := protocol.SelfSigned(false, name)
	if e != nil {
		panic(e)
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		panic(e)
	}
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return l, net.JoinHostPort(name, p), pair
}
func spki(c tls.Certificate) string {
	b := sha256.Sum256(c.Leaf.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(b[:])
}
func run() error {
	if os.Geteuid() == 0 {
		return os.ErrPermission
	}
	dir, e := os.MkdirTemp("/tmp", "zslmnas-lab-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	public, name, site := listener("127.0.0.1")
	defer public.Close()
	admin, panelName, panel := listener("panel.test")
	defer admin.Close()
	home, localName, localCert := listener("home.test")
	defer home.Close()
	relay, e := server.New(filepath.Join(dir, "server"), server.Config{Name: name, AdminName: panelName, Zone: "nas.test", Site: site, Panel: panel})
	if e != nil {
		return e
	}
	defer relay.Close()
	state, vol, credentials := filepath.Join(dir, "nas"), filepath.Join(dir, "vol"), filepath.Join(dir, "link")
	if e = os.MkdirAll(filepath.Join(vol, "local/data"), 0700); e != nil {
		return e
	}
	if e = os.Mkdir(credentials, 0700); e != nil {
		return e
	}
	control := link.Socket{Path: filepath.Join(dir, "control.sock"), UID: os.Getuid()}
	ingress := link.Socket{Path: filepath.Join(dir, "relay.sock"), UID: os.Getuid()}
	app, e := web.New(web.Config{Dir: state, Volumes: vol, Managed: true, Host: host.NewDemo(vol), Link: &control, Ingress: ingress.Path})
	if e != nil {
		return e
	}
	defer app.Close()
	sample := &http.Server{Handler: app, ReadHeaderTimeout: 8 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{localCert}, MinVersion: tls.VersionTLS13}}
	defer sample.Close()
	stop := make(chan error, 3)
	go func() { stop <- sample.ServeTLS(home, "", "") }()
	go func() { stop <- link.Run(ctx, credentials, control.Path, ingress) }()
	go func() { stop <- relay.Serve(ctx, public, admin) }()
	enc := json.NewEncoder(os.Stdout)
	enc.Encode(map[string]any{"server": name, "admin": "https://" + panelName, "nas": "https://" + localName, "portal": "https://" + name, "pins": []string{spki(site), spki(localCert), spki(panel)}})
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			if scanner.Text() != "browser-pin" {
				break
			}
			// Only the public key digest leaves the lab. No private keys or bearer credentials.
			var a struct {
				Cert []byte
				Key  []byte
			}
			b, e := os.ReadFile(filepath.Join(state, "remote.json"))
			if e != nil || json.Unmarshal(b, &a) != nil {
				break
			}
			cert, e := tls.X509KeyPair(a.Cert, a.Key)
			if e != nil {
				break
			}
			enc.Encode(map[string]string{"pin": spki(cert)})
		}
		cancel()
	}()
	var first error
	left := 3
	select {
	case <-ctx.Done():
	case first = <-stop:
		left--
	}
	cancel()
	sample.Close()
	for range left {
		if err := <-stop; err != nil && first == nil && !errors.Is(err, http.ErrServerClosed) {
			first = err
		}
	}
	return first
}
func main() {
	if e := run(); e != nil {
		log.Fatal(fmt.Sprint(e))
	}
}
