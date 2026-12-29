package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

func otp(secret string, step int64) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	mac := hmac.New(sha1.New, key)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
	b := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(b[b[len(b)-1]&15:])&0x7fffffff%1000000)
}

// Direct requests to the management handler isolate account, cookie and
// source checks from the separate full TLS and browser integration suites.
func TestPanelLifecycle(t *testing.T) {
	db, err := Open(privateDir(t), "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := newPanel(db, Config{AdminName: "localhost:9444", Name: "portal.test:443", Zone: "nas.test", Site: certificate(t, false, "portal.test")})
	addr := "127.0.0.1:1256"
	origin := "https://localhost:9444"
	var session *http.Cookie
	var csrf string
	var site string
	type object = map[string]any
	call := func(code int, payload object) object {
		t.Helper()
		method := "POST"
		if payload == nil {
			method = "GET"
		}
		data, _ := json.Marshal(payload)
		r := httptest.NewRequest(method, "https://localhost:9444/api", bytes.NewReader(data))
		r.TLS.ServerName = "localhost"
		r.RemoteAddr = addr
		if session != nil {
			r.AddCookie(session)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-ZSLM-NAS", "1")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Sec-Fetch-Site", site)
		res := httptest.NewRecorder()
		p.ServeHTTP(res, r)
		if res.Code != code || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%v returned %d, expected %d", payload["action"], res.Code, code)
		}
		if got := res.Result().Cookies(); len(got) > 0 {
			c := got[0]
			if c.Name != cookieName || !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/" || c.SameSite != http.SameSiteStrictMode {
				t.Fatal("insecure cookie")
			}
			if c.MaxAge >= 0 {
				session = c
			}
		}
		var result object
		if err := json.Unmarshal(res.Body.Bytes(), &result); err != nil && code == 200 {
			t.Fatal(err)
		}
		return result
	}
	addr = "192.0.2.33:2500"
	if first := call(200, nil); first["secret"] != nil || first["qr"] != nil {
		t.Fatal("MFA seed exposed to remote setup")
	}
	call(403, object{"action": "setup"})
	addr = "127.0.0.1:1256"
	site = "same-site"
	call(403, nil)
	site = "same-origin"
	enrollment := call(200, nil)
	secret := enrollment["secret"].(string)
	if len(enrollment["qr"].(string)) < 1000 {
		t.Fatal("no offline enrollment symbol")
	}
	pw := secure.Random(24)
	step := time.Now().Unix() / 30
	initial := otp(secret, step-1)
	setup := object{"action": "setup", "name": "manager", "code": initial, "password": pw}
	origin = "https://portal.test"
	call(403, setup)
	origin = "https://localhost:9444"
	call(200, setup)
	if session == nil || !p.initialized() {
		t.Fatal("missing session")
	}
	first := session
	call(403, setup)
	setup["action"] = "login"
	call(403, setup) // replay of the setup code
	data := call(200, nil)
	csrf = data["csrf"].(string)
	if data["secret"] != nil || data["qr"] != nil || data["account"] != "manager" {
		t.Fatal("panel leaked a secret")
	}
	addr = "192.0.2.33:2501"
	if call(200, nil)["account"] != nil {
		t.Fatal("session moved to another source")
	}
	addr = "127.0.0.1:1256"
	add := object{"action": "create", "name": "NAS", "password": pw, "days": 15}
	csrf = "bad"
	call(401, add)
	csrf = data["csrf"].(string)
	pair := call(200, add)
	tok := pair["token"].(string)
	call(400, object{"action": "revoke", "id": tok, "token": tok, "password": pw})
	if event := db.db.Log[len(db.db.Log)-1]; event.Action != "change-denied" || event.Actor != "manager" || event.Device != "" || event.Token != "" {
		t.Fatal("failed action leaked unverified inputs")
	}
	id := pair["id"].(string)
	b, _ := json.Marshal(call(200, nil))
	if bytes.Contains(b, []byte(tok[17:])) || bytes.Contains(b, []byte(db.db.Devices[id].Tokens[0].Verify)) || bytes.Contains(b, []byte(secret)) {
		t.Fatal("panel disclosed a saved secret")
	}
	ref := data["sessions"].([]any)[0].(object)["reference"]
	setup["code"] = otp(secret, step)
	session = nil
	call(200, setup)
	if session == nil || session.Value == first.Value {
		t.Fatal("did not rotate session")
	}
	second := session
	csrf = call(200, nil)["csrf"].(string)
	call(200, object{"action": "session", "password": pw, "reference": ref})
	session = first
	if call(200, nil)["account"] != nil {
		t.Fatal("revoked login was accepted")
	}
	session = second
	change := object{"action": "account", "name": "owner", "password": pw, "allow": []string{"127.0.0.0/8"}, "code": setup["code"]}
	call(403, change) // even a recent login needs a fresh MFA step for account edits
	change["code"] = otp(secret, time.Now().Unix()/30+1)
	call(200, change)
	if call(200, nil)["account"] != nil || len(p.sessions) != 0 {
		t.Fatal("old session survived account change")
	}
	addr = "192.0.2.33:2501"
	call(403, nil)
	if validPrefixes([]string{"127.0.0.1/8"}) || validPrefixes([]string{"::ffff:127.0.0.1/128"}) || validPrefixes([]string{"invalid"}) {
		t.Fatal("invalid source network accepted")
	}
	db.Close()
	reopened, err := Open(strings.TrimSuffix(db.path, "/server.json"), "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.db.Admin.Name != "owner" || reopened.db.Admin.LastStep <= step {
		t.Fatal("account or MFA counter not durable")
	}
}

func TestPanelIdleAndExpiry(t *testing.T) {
	p := &panel{sessions: map[string]*adminSession{}}
	now := time.Now()
	r := httptest.NewRequest("GET", "https://localhost/api", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: "test"})
	key := secure.Digest("test")
	s := &adminSession{key: key, ip: "127.0.0.1", start: now.Add(-time.Hour), last: now.Add(-time.Minute)}
	p.sessions[key] = s
	r.Header.Set("X-Background", "1")
	before := s.last
	if p.session(r, s.ip) != s || s.last != before {
		t.Fatal("background poll extended session")
	}
	s.last = now.Add(-31 * time.Minute)
	if p.session(r, s.ip) != nil {
		t.Fatal("idle session")
	}
	s.start = now.Add(-9 * time.Hour)
	s.last = now
	p.sessions[key] = s
	if p.session(r, s.ip) != nil {
		t.Fatal("expired session")
	}
}
