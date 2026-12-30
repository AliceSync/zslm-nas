package ups

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestClosedPolicy(t *testing.T) {
	good := Policy{Mode: "network", Name: "rack-1", Host: "192.168.10.8", TLS: true, Server: "ups.example.net", Shutdown: true, Delay: 180}
	if good.Validate() != nil {
		t.Fatal(good.Validate())
	}
	for _, f := range []func(*Policy){
		func(p *Policy) { p.Mode = "unknown" }, func(p *Policy) { p.USB = "0000:0000" }, func(p *Policy) { p.Host = "example.com" },
		func(p *Policy) { p.Host = "169.254.169.254" }, func(p *Policy) { p.Host = "8.8.8.8" }, func(p *Policy) { p.Host = "::ffff:10.0.0.1" },
		func(p *Policy) { p.Host = "10.0.0.1:1" }, func(p *Policy) { p.Host = "fe80::1%eth0" },
		func(p *Policy) { p.Server = "*.example.org" }, func(p *Policy) { p.Server = " " }, func(p *Policy) { p.Name = "a\nSET" },
		func(p *Policy) { p.CA = "-----BEGIN PRIVATE KEY-----" }, func(p *Policy) { p.TLS = false; p.Server = "" }, func(p *Policy) { p.Delay = 20 },
		func(p *Policy) { p.Charge = 101 }, func(p *Policy) { p.Shutdown = false }, func(p *Policy) { p.CA = strings.Repeat("a", 8193) },
	} {
		v := good
		f(&v)
		if v.Validate() == nil {
			t.Error("unsafe device config", v.Mode, v.Host, v.Name)
		}
	}
	for _, v := range []Policy{{Mode: "usb", USB: "0000:1;23"}, {Mode: "off", Shutdown: true}, {Mode: "usb", USB: "1234:aa00", Host: "10.0.0.3"}, {Mode: "network", Host: "10.0.0.3", Name: "a", CA: "not verified"}} {
		if v.Validate() == nil {
			t.Fatal(v)
		}
	}
}
func TestSnapshots(t *testing.T) {
	usb := "SETINFO ups.status \"OB LB DISCHRG\"\nSETINFO battery.charge \"23.3\"\nDATAOK\nDUMPDONE\n"
	r, e := parseList(strings.NewReader(usb), true, "")
	if e != nil || !r.Battery || !r.Low || r.Charge == nil || *r.Charge != 23.3 {
		t.Fatal(r, e)
	}
	for _, s := range []string{"DATASTALE\n" + usb, strings.TrimSuffix(usb, "DUMPDONE\n"), strings.Replace(usb, "OB LB", "OB OL", 1), strings.Replace(usb, "OB LB", "OFF", 1), strings.Replace(usb, "OB LB", "OB unknown", 1), "SETINFO ups.status \"OL\"\n" + usb, strings.Repeat("x", 4200) + "\n" + usb, strings.Repeat("x\n", 65536) + usb} {
		if _, e := parseList(strings.NewReader(s), true, ""); e == nil {
			t.Fatal("bad snapshot accepted")
		}
	}
	if n := number("NaN", 100); n != nil {
		t.Fatal("invalid charge")
	}
	for _, s := range []string{"BEGIN LIST VAR demo\nVAR other ups.status \"OL\"\nEND LIST VAR demo\n", "ERR DATA-STALE\n", "BEGIN LIST VAR demo\nVAR demo ups.status \"OB\"\nEND LIST VAR other\n"} {
		if _, e := parseList(strings.NewReader(s), false, "demo"); e == nil {
			t.Fatal("mismatched snapshot accepted")
		}
	}
}
func TestChronology(t *testing.T) {
	p := Policy{Mode: "usb", USB: "1234:abcd", Shutdown: true, Delay: 30}
	start := time.Now()
	var s Sequence
	battery := Reading{Battery: true}
	low := Reading{Battery: true, Low: true}
	for _, row := range []struct {
		second int
		r      *Reading
		want   bool
	}{
		{0, &battery, false}, {10, &battery, false}, {20, &battery, false}, {30, &battery, true},
		{40, &Reading{}, false}, {50, &low, false}, {51, &low, false}, {60, &low, false}, {70, &low, true},
		{80, nil, false}, {90, &low, false}, {100, &low, false}, {130, &low, false}, {140, &low, false},
		{150, &Reading{Battery: true, Inhibit: true}, false}, {160, &low, false}, {170, &low, false}, {180, &low, true},
	} {
		now := start.Add(time.Duration(row.second) * time.Second)
		if (s.Observe(now, p, row.r) != "") != row.want {
			t.Fatal(row.second, s)
		}
	}
	s = Sequence{}
	p.Delay, p.Charge = 0, 25
	val := 22.0
	for i := range 3 {
		if (s.Observe(start.Add(time.Duration(i)*Period), p, &Reading{Battery: true, Charge: &val}) != "") != (i == 2) {
			t.Fatal(i)
		}
	}
	for i := range 6 {
		if s.Observe(start.Add(time.Duration(i+4)*Period), p.Source(), &low) != "" {
			t.Fatal("monitor-only shutdown")
		}
	}
}
func pair(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "LAB"}, DNSNames: []string{"ups.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
func TestTLSAndNoFallback(t *testing.T) {
	cert, ca := pair(t)
	for _, tc := range []string{"ok", "no-starttls", "wrong-name", "unknown-ca"} {
		t.Run(tc, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close()
			done := make(chan error, 1)
			go func() {
				defer peer.Close()
				peer.SetDeadline(time.Now().Add(3 * time.Second))
				header, err := bufio.NewReader(peer).ReadString('\n')
				if err != nil || header != "STARTTLS\n" {
					done <- fmt.Errorf("bad hello %q %v", header, err)
					return
				}
				if tc == "no-starttls" {
					_, _ = io.WriteString(peer, "ERR UNKNOWN\n")
					done <- nil
					return
				}
				_, _ = io.WriteString(peer, "OK STARTTLS\n")
				conn := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				if err = conn.Handshake(); err != nil {
					if tc == "ok" {
						done <- err
					} else {
						done <- nil
					}
					return
				}
				header, err = bufio.NewReader(conn).ReadString('\n')
				if tc != "ok" || err != nil || header != "LIST VAR rack\n" {
					done <- fmt.Errorf("unexpected read %q %v", header, err)
					return
				}
				_, err = io.WriteString(conn, "BEGIN LIST VAR rack\nVAR rack ups.status \"OL\"\nVAR rack battery.runtime \"240\"\nEND LIST VAR rack\n")
				done <- err
			}()
			p := Policy{Mode: "network", Host: "10.0.0.1", Name: "rack", Server: "ups.test", TLS: true, CA: ca, Shutdown: true}
			if tc == "wrong-name" {
				p.Server = "other.test"
			} else if tc == "unknown-ca" {
				p.CA = ""
			}
			r, e := readServer(context.Background(), client, p)
			_ = client.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if (e == nil) != (tc == "ok") || e == nil && (r.Runtime == nil || *r.Runtime != 240) {
				t.Fatal(r, e)
			}
		})
	}
}
