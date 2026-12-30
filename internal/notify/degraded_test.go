package notify

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWebDegradedPreservesExistingSecrets(t *testing.T) {
	tmp := t.TempDir()
	users := func() map[string]bool { return map[string]bool{"owner": true} }
	sender := &capture{}
	c, e := Open(tmp, users, sender)
	if e != nil {
		t.Fatal(e)
	}
	mail := Mail{Host: "smtp.example.org", Port: 587, Mode: "starttls", User: "owner", Secret: "test-only", From: "me@example.org", Email: "me@example.org"}
	if e = c.Update("owner", func(p *Profile) error { p.Mail = mail; return nil }); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(c.path, []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	c, e = OpenForWeb(tmp, users, sender)
	if e == nil || !c.HasProfiles() || c.Profile("owner").Mail != mail || c.path != "" {
		t.Fatal("lost intact MFA transport")
	}
	if e = c.SendCode(t.Context(), mail, "test", "test"); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(tmp, "notifications", "accounts.box")
	bad := []byte("invalid ciphertext")
	if e = os.WriteFile(file, bad, 0600); e != nil {
		t.Fatal(e)
	}
	c, e = OpenForWeb(tmp, users, sender)
	if e == nil || c.HasProfiles() || c.path != "" {
		t.Fatal("unsafe inbox")
	}
	if c.SendCode(t.Context(), mail, "test", "test") == nil || c.Update("owner", func(p *Profile) error { return nil }) == nil {
		t.Fatal("using invalid profile")
	}
	if got, e := os.ReadFile(file); e != nil || !bytes.Equal(bad, got) {
		t.Fatal("replaced secret")
	}
}
