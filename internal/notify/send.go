package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

var ErrDelivery = errors.New("推送失败，请检查服务地址、证书、令牌和网络设置")
var ErrMail = errors.New("邮件发送失败，请检查 SMTP 地址、加密方式、授权密码和发件人")

type Sender struct {
	Name    func() string
	Network func(context.Context) (netcfg.Profile, error)
	// Isolated transports for package tests. Production always uses DialService.
	dial  func(context.Context, string, bool) (net.Conn, error)
	roots *x509.CertPool
}

func (s Sender) name() string {
	if s.Name != nil {
		if n := s.Name(); clean(n, 72) && n != "" {
			return n
		}
	}
	return "作死Nas"
}
func (s Sender) connect(ctx context.Context, service, addr string, lan bool) (net.Conn, error) {
	if s.dial != nil {
		return s.dial(ctx, addr, lan)
	}
	p, err := s.Network(ctx)
	if err != nil {
		return nil, err
	}
	return p.For(service).DialService(ctx, addr, lan)
}

// Deliver accepts trusted system-generated text only. Neither service replies
// nor transport errors (which can contain credentials) are returned verbatim.
func (s Sender) Deliver(ctx context.Context, m Mail, c Channel, title, body string) error {
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	title = strings.Replace(title, "作死Nas · ", s.name()+" · ", 1)
	if !clean(title, 240) || !clean(body, 1024) {
		return ErrDelivery
	}
	if c.Kind == "mail" {
		if err := m.Validate(true); err != nil {
			return err
		}
		if err := s.mail(ctx, m, title, body); err != nil {
			return ErrMail
		}
		return nil
	}
	if e := c.Validate(true, false); e != nil {
		return e
	}
	if err := s.push(ctx, c, title, body); err != nil {
		return ErrDelivery
	}
	return nil
}
func (s Sender) push(ctx context.Context, c Channel, title, body string) error {
	endpoint := strings.TrimRight(c.URL, "/")
	data := map[string]any{"title": title}
	switch c.Kind {
	case "bark":
		endpoint += "/push"
		data["body"] = body
		data["device_key"] = c.Token
		data["group"] = s.name()
	case "gotify":
		endpoint += "/message"
		data["message"] = body
		data["priority"] = 5
	case "ntfy":
		endpoint += "/"
		data["message"] = body
		data["topic"] = c.Topic
	default:
		return ErrDelivery
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Kind == "gotify" {
		req.Header.Set("X-Gotify-Key", c.Token)
	}
	if c.Kind == "ntfy" && c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 12 * time.Second, MaxResponseHeaderBytes: 16 << 10,
		TLSHandshakeTimeout: 10 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return s.connect(ctx, netcfg.Push, address, c.LAN)
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ErrDelivery
	}
	if c.Kind == "bark" {
		var result struct {
			Code int `json:"code"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result) != nil || result.Code != 200 {
			return ErrDelivery
		}
	}
	return nil
}

// SMTP hosts are chosen by users. Bound the entire inbound conversation,
// including the unauthenticated STARTTLS greeting and multi-line replies.
// Place the limit under TLS so net/smtp can still verify the TLS connection.
const smtpReplyBudget = 192 << 10

type smtpConn struct {
	net.Conn
	left int
}

func (c *smtpConn) Read(b []byte) (int, error) {
	if c.left <= 0 {
		return 0, ErrMail
	}
	n, err := c.Conn.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

type loginAuth struct {
	user, pass, host string
	step             int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS || a.host != server.Name {
		return "", nil, ErrMail
	}
	return "LOGIN", nil, nil
}
func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.pass), nil
	}
	return nil, ErrMail
}
func (s Sender) mail(ctx context.Context, m Mail, title, body string) error {
	raw, err := s.connect(ctx, netcfg.Mail, net.JoinHostPort(m.Host, strconv.Itoa(m.Port)), m.LAN)
	if err != nil {
		return err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	conf := &tls.Config{ServerName: m.Host, RootCAs: s.roots, MinVersion: tls.VersionTLS12}
	var conn net.Conn = &smtpConn{Conn: raw, left: smtpReplyBudget}
	if m.Mode == "tls" {
		conn = tls.Client(conn, conf)
	}
	client, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if err = client.Hello("zslm-nas.local"); err != nil {
		return err
	}
	if m.Mode == "starttls" {
		if offered, _ := client.Extension("STARTTLS"); !offered {
			return ErrMail
		}
		if err = client.StartTLS(conf); err != nil {
			return err
		}
	}
	if state, ok := client.TLSConnectionState(); !ok || len(state.VerifiedChains) == 0 {
		return ErrMail
	}
	if m.User != "" {
		ok, list := client.Extension("AUTH")
		if !ok {
			return ErrMail
		}
		var auth smtp.Auth
		for _, mechanism := range strings.Fields(strings.ToUpper(list)) {
			if mechanism == "PLAIN" {
				auth = smtp.PlainAuth("", m.User, m.Secret, m.Host)
				break
			}
			if mechanism == "LOGIN" {
				auth = &loginAuth{user: m.User, pass: m.Secret, host: m.Host}
			}
		}
		if auth == nil {
			return ErrMail
		}
		if err = client.Auth(auth); err != nil {
			return err
		}
	}
	if err = client.Mail(m.From); err != nil {
		return err
	}
	if err = client.Rcpt(m.Email); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	_, err = fmt.Fprintf(w, "Date: %s\r\nMessage-ID: <%s@zslm-nas.local>\r\nFrom: %s <%s>\r\nTo: <%s>\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n", time.Now().Format(time.RFC1123Z), secure.Random(16), mime.QEncoding.Encode("UTF-8", s.name()), m.From, m.Email, mime.QEncoding.Encode("UTF-8", title))
	if err != nil {
		return err
	}
	for len(encoded) > 0 {
		n := min(len(encoded), 76)
		if _, err = io.WriteString(w, encoded[:n]+"\r\n"); err != nil {
			return err
		}
		encoded = encoded[n:]
	}
	if err = w.Close(); err != nil {
		return err
	}
	// Accepted DATA is authoritative even if the server closes before QUIT.
	_ = client.Quit()
	return nil
}
