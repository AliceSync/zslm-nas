package secure

import (
	"testing"
	"time"
)

func TestTOTP(t *testing.T) {
	// RFC 6238 test secret, six digit truncation.
	const key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if got := code(key, 1); got != "287082" {
		t.Error(got)
	}
	now := time.Unix(59, 0)
	step, ok := VerifyCode(key, "287082", 0, now)
	if !ok || step != 1 {
		t.Fatal(step)
	}
	if _, ok = VerifyCode(key, "287082", step, now); ok {
		t.Error("replayed code")
	}
}
func TestPasswords(t *testing.T) {
	if _, err := NewPassword("weak"); err == nil {
		t.Error("weak password")
	}
	p, err := NewPassword("a long passphrase")
	if err != nil || !p.Check("a long passphrase") || p.Check("a wrong password") {
		t.Fatal(err)
	}
}
