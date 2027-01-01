// Command registry is an offline, read-only Docker registry for smoke tests.
// The listener is fixed to an isolated network namespace. It never downloads
// a base image. Its only input is the locally built tools/lab/payload binary.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const host = "10.194.89.2"
const v2 = "/v2/lab/payload/"
const configType = "application/vnd.docker.container.image.v1+json"
const layerType = "application/vnd.docker.image.rootfs.diff.tar.gzip"
const manifestType = "application/vnd.docker.distribution.manifest.v2+json"

func digest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }
func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
func marshal(obj any) []byte { data, e := json.Marshal(obj); must(e); return data }
func identity() tls.Certificate {
	now := time.Now()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ZSLM disposable lab CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(5 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	must(e)
	srvPub, srvPriv, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	srv := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP(host)}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf, e := x509.CreateCertificate(rand.Reader, srv, ca, srvPub, priv)
	must(e)
	must(os.WriteFile("lab.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	return tls.Certificate{Certificate: [][]byte{leaf}, PrivateKey: srvPriv}
}

const registryAddress = host + ":5443"

// Serve only our own test endpoint in the same private namespace. No client
// input supplies an upstream address. A proxied request reaches the TLS
// listener from the lab's own address, not the appliance-side veth.
func fixedConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Host != registryAddress {
		http.Error(w, "only the fixture registry is available", http.StatusForbidden)
		return
	}
	upstream, err := net.DialTimeout("tcp4", registryAddress, 3*time.Second)
	if err != nil {
		http.Error(w, "fixture unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	c, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	until := time.Now().Add(45 * time.Second)
	if c.SetDeadline(until) != nil || upstream.SetDeadline(until) != nil {
		return
	}
	if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	go func() {
		defer upstream.Close()
		io.Copy(upstream, rw.Reader)
	}()
	io.Copy(c, upstream)
}
func main() {
	if os.Geteuid() == 0 {
		log.Fatal("run as lab user")
	}
	payload, e := os.ReadFile("payload")
	must(e)
	var raw, zip bytes.Buffer
	tw := tar.NewWriter(&raw)
	must(tw.WriteHeader(&tar.Header{Name: "payload", Mode: 0555, Size: int64(len(payload))}))
	_, e = tw.Write(payload)
	must(e)
	must(tw.Close())
	z := gzip.NewWriter(&zip)
	_, e = z.Write(raw.Bytes())
	must(e)
	must(z.Close())
	cfg := marshal(map[string]any{"architecture": runtime.GOARCH, "os": "linux", "config": map[string]any{"Entrypoint": []string{"/payload"}, "Volumes": map[string]any{"/work": struct{}{}}}, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{digest(raw.Bytes())}}})
	desc := func(t string, data []byte) any {
		return map[string]any{"mediaType": t, "size": len(data), "digest": digest(data)}
	}
	manifest := marshal(map[string]any{"schemaVersion": 2, "mediaType": manifestType, "config": desc(configType, cfg), "layers": []any{desc(layerType, zip.Bytes())}})
	endpoint := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "invalid method", 405)
			return
		}
		if r.URL.Path == "/catalog.json" || r.URL.Path == v2+"manifests/test" {
			client, _, _ := net.SplitHostPort(r.RemoteAddr)
			if client == host {
				fmt.Println("lab-proxy", r.URL.Path)
			} else if client == "10.194.89.1" {
				fmt.Println("lab-direct", r.URL.Path)
			}
		}
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		var data []byte
		kind := "application/octet-stream"
		switch r.URL.Path {
		case "/catalog.json", "/pocket-notes/0.9.0.gnapp":
			file := "catalog.json"
			if strings.HasSuffix(r.URL.Path, ".gnapp") {
				file = "notes.gnapp"
			}
			content, e := os.ReadFile(file)
			if e != nil {
				http.NotFound(w, r)
				return
			}
			data = content
		case "/v2/":
			data = []byte("{}")
		case v2 + "manifests/test", v2 + "manifests/" + digest(manifest), v2 + "manifests/delay":
			if strings.HasSuffix(r.URL.Path, "delay") {
				select {
				case <-time.After(15 * time.Second):
				case <-r.Context().Done():
					return
				}
			}
			data = manifest
			kind = manifestType
		case v2 + "blobs/" + digest(cfg):
			data = cfg
		case v2 + "blobs/" + digest(zip.Bytes()):
			data = zip.Bytes()
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Docker-Content-Digest", digest(data))
		_, _ = w.Write(data)
	}
	proxy := http.Server{Addr: host + ":5444", Handler: http.HandlerFunc(fixedConnect), ReadHeaderTimeout: 5 * time.Second}
	go func() { log.Fatal(proxy.ListenAndServe()) }()
	s := http.Server{Addr: registryAddress, Handler: http.HandlerFunc(endpoint), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity()}}}
	fmt.Println("ready", digest(manifest))
	log.Fatal(s.ListenAndServeTLS("", ""))
}
