package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func TestSMTPVerifiedTLS(t *testing.T) {
	dir := t.TempDir()
	cert, _, e := secure.Certificate(filepath.Join(dir, "cert"), filepath.Join(dir, "key"), true)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	for _, mode := range []string{"starttls", "tls", "login", "downgrade", "wrong-cert"} {
		t.Run(mode, func(t *testing.T) {
			m := Mail{Host: "localhost", User: "alice", Secret: "example-pass", Mode: "starttls", From: "sender@example.org", Email: "alice@example.org", Port: 587}
			if mode == "tls" || mode == "wrong-cert" {
				m.Port = 465
				m.Mode = "tls"
			}
			if mode == "wrong-cert" {
				m.Host = "untrusted.example"
			}
			done := make(chan error, 1)
			s := Sender{roots: roots, dial: func(_ context.Context, dst string, _ bool) (net.Conn, error) {
				client, server := net.Pipe()
				go func() { done <- serveTestSMTP(server, cert, mode) }()
				return client, nil
			}}
			err := s.Deliver(t.Context(), m, Channel{Kind: "mail"}, "本机测试", "验证码 123456")
			if server := <-done; server != nil {
				t.Fatal(server)
			}
			if (err == nil) != (mode == "tls" || mode == "starttls" || mode == "login") {
				t.Fatalf("unexpected send result %v", err)
			}
		})
	}
}
func serveTestSMTP(raw net.Conn, cert tls.Certificate, mode string) error {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	conf := &tls.Config{Certificates: []tls.Certificate{cert}}
	conn := raw
	if mode == "tls" || mode == "wrong-cert" {
		conn = tls.Server(raw, conf)
	}
	if _, e := fmt.Fprint(conn, "220 smtp.example.org ESMTP\r\n"); e != nil {
		if mode == "wrong-cert" {
			return nil
		}
		return e
	}
	read := bufio.NewReader(conn)
	encrypted := mode == "tls"
	received := false
	for {
		line, err := read.ReadString('\n')
		if err != nil {
			if mode == "downgrade" || mode == "wrong-cert" {
				return nil
			}
			return err
		}
		line = strings.TrimSuffix(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "EHLO "):
			fmt.Fprint(conn, "250-smtp.example.org\r\n")
			if !encrypted && mode != "downgrade" {
				fmt.Fprint(conn, "250-STARTTLS\r\n")
			}
			if mode == "login" {
				fmt.Fprint(conn, "250 AUTH LOGIN\r\n")
			} else {
				fmt.Fprint(conn, "250 AUTH PLAIN LOGIN\r\n")
			}
		case line == "STARTTLS":
			fmt.Fprint(conn, "220 Begin TLS\r\n")
			conn = tls.Server(raw, conf)
			read = bufio.NewReader(conn)
			encrypted = true
		case strings.TrimSpace(line) == "AUTH LOGIN":
			if !encrypted || mode != "login" {
				return fmt.Errorf("unexpected login")
			}
			for _, expected := range []string{"alice", "example-pass"} {
				fmt.Fprint(conn, "334 QQ==\r\n")
				answer, err := read.ReadString('\n')
				if err != nil || strings.TrimSpace(answer) != base64.StdEncoding.EncodeToString([]byte(expected)) {
					return fmt.Errorf("invalid LOGIN response")
				}
			}
			fmt.Fprint(conn, "235 ok\r\n")
		case strings.HasPrefix(line, "AUTH "):
			if !encrypted || line != "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00alice\x00example-pass")) {
				return fmt.Errorf("credentials sent without TLS or invalid authentication")
			}
			fmt.Fprint(conn, "235 ok\r\n")
		case strings.HasPrefix(line, "MAIL FROM:<sender@example.org>"), line == "RCPT TO:<alice@example.org>":
			if !encrypted {
				return fmt.Errorf("envelope before TLS")
			}
			fmt.Fprint(conn, "250 ok\r\n")
		case line == "DATA":
			fmt.Fprint(conn, "354 continue\r\n")
			lines, err := textproto.NewReader(read).ReadDotLines()
			if err != nil || !strings.Contains(strings.Join(lines, "\n"), base64.StdEncoding.EncodeToString([]byte("验证码 123456"))) {
				return fmt.Errorf("invalid data")
			}
			received = true
			fmt.Fprint(conn, "250 accepted\r\n")
		case line == "QUIT":
			if !received {
				return fmt.Errorf("no data")
			}
			fmt.Fprint(conn, "221 bye\r\n")
			return nil
		default:
			return fmt.Errorf("unexpected SMTP command")
		}
	}
}

func TestPushFormatsAndRedirect(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen[r.URL.Path]++
		var m map[string]any
		if r.Method != "POST" || r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&m) != nil || m["title"] != "作死Nas" {
			t.Error("request format")
			return
		}
		switch r.URL.Path {
		case "/push":
			if m["device_key"] != "testkey" || m["body"] != "正文" {
				t.Error("bark payload")
			}
			fmt.Fprint(w, `{"code":200}`)
		case "/message":
			if r.Header.Get("X-Gotify-Key") != "testkey" || m["message"] != "正文" {
				t.Error("gotify payload")
			}
		case "/":
			if r.Header.Get("Authorization") != "Bearer testkey" || m["topic"] != "testtopic" {
				t.Error("ntfy payload")
			}
		case "/redirect/message":
			http.Redirect(w, r, "https://example.com/leak", 307)
		default:
			t.Error("redirect followed")
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	s := Sender{roots: roots, dial: func(ctx context.Context, addr string, _ bool) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	for _, kind := range []string{"bark", "ntfy", "gotify", "redirect"} {
		ch := Channel{Label: "test", Kind: kind, URL: "https://example.com", Token: "testkey", Events: []string{"app"}}
		if kind == "ntfy" {
			ch.Topic = "testtopic"
		}
		if kind == "redirect" {
			ch.Kind = "gotify"
			ch.URL += "/redirect"
		}
		if err := s.Deliver(t.Context(), Mail{}, ch, "作死Nas", "正文"); (err != nil) != (kind == "redirect") {
			t.Fatal(kind, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 4 {
		t.Fatal(seen)
	}
}

func TestSMTPBoundedGreeting(t *testing.T) {
	m := Mail{Host: "smtp.example.org", Port: 587, Mode: "starttls", From: "alice@example.org", Email: "bob@example.org"}
	sent := make(chan int, 1)
	s := Sender{dial: func(context.Context, string, bool) (net.Conn, error) {
		c, peer := net.Pipe()
		go func() {
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			n, _ := peer.Write([]byte("220 " + strings.Repeat("z", 2*smtpReplyBudget)))
			sent <- n
		}()
		return c, nil
	}}
	if err := s.Deliver(t.Context(), m, Channel{Kind: "mail"}, "title", "body"); err != ErrMail {
		t.Fatal(err)
	}
	if n := <-sent; n != smtpReplyBudget {
		t.Fatal("unbounded SMTP greeting", n)
	}
}
