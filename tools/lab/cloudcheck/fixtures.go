// All listeners in this test live on loopback in the disposable guest.
// The CONNECT fixture has three fixed local destinations. It is never a
// general-purpose proxy. No network service starts outside a verified VM.
package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const (
	relayHost   = "relay.zslmnas.test:9445"
	relayTCP    = "127.0.0.1:9445"
	resolverTCP = "127.0.0.1:19451"
	proxyTCP    = "127.0.0.1:19452"
	mailTCP     = "127.0.0.1:19454"
	fileTCP     = "127.0.0.1:19453"
	fileHost    = "fixture.zslmnas.example.com"
	virtualIP   = "93.184.216.34"
	aptContent  = "ZSLM NAS isolated APT data\n"
	samplePath  = "/local/relay-sample.bin"
)

type fixture struct {
	alerts
	password                         string
	sample                           string
	doh, links, answers, apt, ranges atomic.Int64
}

func (f *fixture) connect(w http.ResponseWriter, r *http.Request) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("lab:"+f.password))
	if r.Method != "CONNECT" || r.Header.Get("Proxy-Authorization") != want {
		w.WriteHeader(403)
		return
	}
	var target string
	switch r.Host {
	case relayTCP:
		target = relayTCP
	case resolverTCP:
		target = resolverTCP
	case virtualIP + ":465":
		target = mailTCP
	case virtualIP + ":443":
		target = fileTCP
	default:
		w.WriteHeader(403)
		return
	}
	backend, err := net.DialTimeout("tcp4", target, 5*time.Second)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	defer backend.Close()
	c, wr, e := w.(http.Hijacker).Hijack()
	if e != nil {
		return
	}
	defer c.Close()
	if r.Host == relayTCP {
		f.links.Add(1)
	} else if target == resolverTCP {
		f.doh.Add(1)
	}
	wr.WriteString("HTTP/1.1 200 OK\r\n\r\n")
	wr.Flush()
	go func() { defer c.Close(); io.Copy(c, backend) }()
	io.Copy(backend, wr.Reader)
}

func (f *fixture) dns(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
		w.WriteHeader(400)
		return
	}
	q, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || len(q) < 17 || binary.BigEndian.Uint16(q[4:]) != 1 {
		w.WriteHeader(400)
		return
	}
	var parts []string
	pos := 12
	for pos < len(q) && q[pos] != 0 {
		n := int(q[pos])
		if n > 63 || pos+1+n >= len(q) {
			w.WriteHeader(400)
			return
		}
		parts = append(parts, string(q[pos+1:pos+1+n]))
		pos += n + 1
	}
	if pos+5 > len(q) {
		w.WriteHeader(400)
		return
	}
	name := strings.ToLower(strings.Join(parts, "."))
	answer := []byte{192, 0, 2, 44}
	if name == "relay.zslmnas.test" {
		answer = []byte{127, 0, 0, 1}
	}
	if name == fileHost {
		answer = net.ParseIP(virtualIP).To4()
	}
	resp := append([]byte(nil), q[:pos+5]...)
	resp[2], resp[3] = 0x81, 0x80
	clear(resp[6:12])
	if name != "relay.zslmnas.test" && name != "probe.zslmnas.test" && name != fileHost {
		resp[3] |= 3
	} else if binary.BigEndian.Uint16(q[pos+1:]) == 1 {
		f.answers.Add(1)
		resp[7] = 1
		resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
		resp = append(resp, answer...)
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(resp)
}

// This numeric IP is input to the CONNECT policy only. connect() always
// sends accepted traffic to one of its fixed loopback listeners.
func (f *fixture) files(w http.ResponseWriter, r *http.Request) {
	if r.Host != fileHost || r.TLS == nil || r.TLS.ServerName != fileHost ||
		r.Header.Get("Proxy-Authorization") != "" {
		w.WriteHeader(403)
		return
	}
	if r.Method == "POST" {
		f.push(w, r)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	switch r.URL.Path {
	case "/apt.bin":
		f.apt.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		io.WriteString(w, aptContent)
	case "/sample.bin":
		if !strings.HasPrefix(r.Header.Get("Range"), "bytes=") {
			w.WriteHeader(400)
			return
		}
		f.ranges.Add(1)
		w.Header().Set("ETag", `"nas-content-v1"`)
		http.ServeContent(w, r, "sample.bin", time.Time{}, strings.NewReader(f.sample))
	default:
		w.WriteHeader(404)
	}
}

func (f *fixture) serve() {
	f.mailServer()
	// Distinct blocks expose ordering mistakes at every Range boundary.
	var sample strings.Builder
	for _, block := range []string{"a", "b", "c", "d"} {
		sample.WriteString(strings.Repeat(block, 2<<20))
	}
	sample.WriteString("end")
	f.sample = sample.String()
	for _, item := range []struct {
		addr    string
		handler http.HandlerFunc
	}{{proxyTCP, f.connect}, {resolverTCP, f.dns}, {fileTCP, f.files}} {
		l, e := net.Listen("tcp4", item.addr)
		must(e)
		if item.addr != proxyTCP {
			pair, err := tls.LoadX509KeyPair("resolver.crt", "resolver.key")
			must(err)
			l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
		}
		srv := http.Server{Handler: item.handler, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
		go func() {
			if srv.Serve(l) != nil {
				os.Exit(1)
			}
		}()
	}
}
