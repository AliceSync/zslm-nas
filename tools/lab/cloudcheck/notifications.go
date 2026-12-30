package main

// This fixture only runs inside the offline, disposable QEMU guest. Every
// SMTP, push and APT connection must traverse its authenticated proxy.
// The proxy routes the single synthetic destination to loopback listeners.
import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

const notices = "/api/notifications"
const testSystemName = "晴湾服务器"
const delivered = testSystemName + " · 上传完成"

type alerts struct {
	mailbox, key string
	codes, posts chan string
}

func (f *fixture) mailServer() {
	f.mailbox, f.key = secure.Random(12), secure.Random(16)
	f.codes, f.posts = make(chan string, 8), make(chan string, 16)
	pair, err := tls.LoadX509KeyPair("resolver.crt", "resolver.key")
	must(err)
	l, err := tls.Listen("tcp4", mailTCP, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	must(err)
	go func() {
		for {
			c, err := l.Accept()
			must(err)
			go f.receive(c)
		}
	}()
}

func (f *fixture) receive(c net.Conn) {
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(30 * time.Second)))
	t := textproto.NewConn(c)
	defer t.Close()
	answer := func(response string) { must(t.PrintfLine("%s", response)) }
	expect := func(command, response string) {
		line, e := t.ReadLine()
		must(e)
		require(line == command, "unexpected SMTP command or test credential")
		answer(response)
	}
	answer("220 lab ESMTP")
	expect("EHLO zslm-nas.local", "250-lab\r\n250 AUTH PLAIN")
	expect("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00sender\x00"+f.mailbox)), "235 authenticated")
	expect("MAIL FROM:<sender@example.org>", "250 sender")
	expect("RCPT TO:<member@example.org>", "250 recipient")
	expect("DATA", "354 message")
	msg, e := mail.ReadMessage(io.LimitReader(t.DotReader(), 8192))
	must(e)
	body, e := io.ReadAll(base64.NewDecoder(base64.StdEncoding, msg.Body))
	must(e)
	subject, e := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	must(e)
	if subject == delivered {
		require(!strings.Contains(string(body), samplePath), "notification included path")
		f.posts <- "mail"
	} else {
		code := regexp.MustCompile(`^验证码 ([0-9]{6})，`).FindSubmatch(body)
		require(len(code) == 2, "missing SMTP verification code")
		f.codes <- string(code[1])
	}
	answer("250 delivered")
	expect("QUIT", "221 bye")
}

func (f *fixture) push(w http.ResponseWriter, r *http.Request) {
	var p object
	must(json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&p))
	require(p["title"] == delivered && !strings.Contains(fmt.Sprint(p), samplePath), "unexpected push content")
	switch r.URL.Path {
	case "/push":
		require(p["device_key"] == f.key+"bark" && p["group"] == testSystemName, "invalid Bark push")
		f.posts <- "bark"
	case "/message":
		require(r.Header.Get("X-Gotify-Key") == f.key+"gotify" && p["message"] != nil, "invalid Gotify push")
		f.posts <- "gotify"
	case "/":
		require(r.Header.Get("Authorization") == "Bearer "+f.key+"ntfy" && p["topic"] == f.key, "invalid ntfy push")
		f.posts <- "ntfy"
	default:
		w.WriteHeader(404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"code":200}`)
}

func (f *fixture) subscribe(lan *client) {
	m := object{"host": fileHost, "port": 465, "mode": "tls", "user": "sender", "secret": f.mailbox, "from": "sender@example.org", "email": "member@example.org"}
	id := lan.call(notices, object{"action": "code", "purpose": "verify", "mail": m}, 200)["challenge"]
	input := object{"action": "verify", "challenge": id, "code": "invalid"}
	lan.call(notices, input, 400)
	profile := func() object { return lan.call(notices, nil, 200)["profile"].(object) }
	require(profile()["mail"].(object)["email"] == "", "unverified address saved")
	input["code"] = <-f.codes
	lan.call(notices, input, 200)
	lan.call(notices, input, 400)
	for _, kind := range []string{"mail", "ntfy", "gotify", "bark"} {
		c := object{"kind": kind, "label": kind, "enabled": true, "events": []string{"file"}}
		if kind != "mail" {
			c["url"] = "https://" + fileHost
			c["token"] = f.key + kind
		}
		if kind == "ntfy" {
			c["topic"] = f.key
		}
		lan.call(notices, object{"action": "save", "channel": c}, 200)
	}
	p := profile()
	require(len(p["channels"].([]any)) == 4 && p["mail"].(object)["email"] == m["email"], "lost subscriptions")
	b, _ := json.Marshal(p)
	require(!strings.Contains(string(b), f.key) && !strings.Contains(string(b), f.mailbox), "notification secrets in API")
	fmt.Println("OK SMTP verification, rejected wrong and reused codes, four redacted subscriptions")
}

func (f *fixture) awaitNotifications(lan *client) {
	seen := map[string]bool{}
	alarm := time.After(90 * time.Second)
	for len(seen) < 4 {
		select {
		case kind := <-f.posts:
			seen[kind] = true
		case <-alarm:
			require(false, "file event did not reach all mail and push channels")
		}
	}
	until := time.Now().Add(30 * time.Second)
	for {
		status := lan.call(notices, nil, 200)["delivery"].(object)
		if len(status) == 4 {
			for _, entry := range status {
				require(entry.(object)["success"] == true, "failed push")
			}
			break
		}
		require(time.Now().Before(until), "missing push receipt")
		time.Sleep(time.Second)
	}
	fmt.Println("OK verified upload triggered SMTP, ntfy, Gotify and Bark on the mandatory proxy")
}

func (f *fixture) secondStep(lan *client, login object, pin string) {
	set := func(action, purpose string) {
		id := lan.call(notices, object{"action": "code", "purpose": purpose}, 200)["challenge"]
		res := lan.call("/api/account", object{"action": action, "challenge": id, "otp": <-f.codes}, 200)
		lan.csrf = res["session"].(object)["csrf"].(string)
	}
	set("enableMail", "enable")
	other := browser("127.0.0.1:443", "127.0.0.1:443", pin)
	check := other.call("/api/login", login, 200)
	require(check["emailOTP"] == true && check["sent"] == true, "SMTP challenge missing")
	other.call("/api/overview", nil, 401)
	auth := object{"user": login["user"], "password": login["password"], "challenge": check["challenge"], "otp": <-f.codes}
	require(other.call("/api/login", auth, 200)["role"] == "admin", "SMTP login")
	other.call("/api/overview", nil, 200)
	set("disableMFA", "disable")
	other.call("/api/overview", nil, 401)
	fmt.Println("OK second step required for access, SMTP enrollment, login and session revocation")
}
