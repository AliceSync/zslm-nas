package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// Reading a form never claims the system. A public IPv4 or IPv6 client may
// register over TLS, but no stale page may overwrite the winning account.
func TestFirstCompletedRegistration(t *testing.T) {
	s, _, b := fixture(t, false)
	if _, err := os.Stat(filepath.Join(s.dir, "bootstrap.key")); !os.IsNotExist(err) {
		t.Fatal("unexpected setup secret")
	}
	b.call(403, "POST", "/api/setup", credential{User: "untrusted", Password: testPW}, "Origin", "https://other.example")
	b.call(400, "POST", "/api/setup", credential{User: "broken", Password: "short"})
	const clients = 12
	start := make(chan struct{})
	type registration struct {
		name   string
		status int
		cookie bool
	}
	results := make(chan registration, clients)
	for i := 0; i < clients; i++ {
		go func() {
			name := fmt.Sprintf("account%d", i)
			payload, _ := json.Marshal(credential{User: name, Password: testPW})
			r := httptest.NewRequest(http.MethodPost, "https://nas/api/setup", bytes.NewReader(payload))
			if i%2 == 0 {
				r.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:4545", i+1)
			} else {
				r.RemoteAddr = fmt.Sprintf("203.0.113.%d:3456", i+1)
			}
			r.Header.Set("X-ZSLM-NAS", "1")
			r.Header.Set("Origin", "https://nas")
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			<-start
			s.ServeHTTP(w, r)
			results <- registration{name, w.Code, len(w.Result().Cookies()) > 0}
		}()
	}
	close(start)
	winner := ""
	for range clients {
		v := <-results
		switch v.status {
		case http.StatusOK:
			if winner != "" || !v.cookie {
				t.Error("multiple winners or missing session")
			}
			winner = v.name
		case http.StatusConflict:
			if v.cookie {
				t.Error("rejected client received session")
			}
		default:
			t.Errorf("unexpected registration result %+v", v)
		}
	}
	if winner == "" {
		t.Fatal("nobody registered")
	}
	reopened, err := model.Open(filepath.Join(s.dir, "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	users := reopened.Snapshot().Users
	if len(users) != 1 || users[winner].Role != "admin" {
		t.Fatal("lost winner")
	}
	if parse(t, b.call(200, "GET", "/api/session", nil))["setup"] != false {
		t.Fatal("registration still open")
	}
	b.call(409, "POST", "/api/setup", credential{User: "late", Password: testPW})
	b.call(200, "POST", "/api/login", credential{User: winner, Password: testPW})
}

func TestRegistrationWhileLoginWorkersBusy(t *testing.T) {
	s, _, b := fixture(t, false)
	for range cap(s.auth.hashing) {
		s.auth.hashing <- struct{}{}
	}
	b.call(200, "POST", "/api/setup", credential{User: "owner", Password: testPW})
	b.call(409, "POST", "/api/setup", credential{User: "second", Password: testPW})
	for range cap(s.auth.hashing) {
		<-s.auth.hashing
	}
	b.call(200, "POST", "/api/login", credential{User: "owner", Password: testPW})
}
