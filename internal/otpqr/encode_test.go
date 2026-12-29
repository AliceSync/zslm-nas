package otpqr

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

const testSeed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func TestEnrollmentSymbols(t *testing.T) {
	// Regression vectors decoded independently with ZBar. The payload uses
	// the same issuer in the label and query and the standard TOTP defaults.
	for _, tc := range []struct{ name, path, sum string }{
		{"NAS", NAS("alice", testSeed), "3ac0ce23ac11ce9845df32e2864e7c934cde24ae1774b1ceee38eae479badb32"},
		{"relay", Server("server.example", testSeed), "c7aebe7f0b0ad0794848a5bb54441e174d7429e843aa897367542ad927744acf"},
	} {
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(tc.path))); got != tc.sum {
			t.Errorf("%s vector changed", tc.name)
		}
	}
	pattern := regexp.MustCompile(`^(M[0-9]+ [0-9]+h[0-9]+v1h-[0-9]+z)+$`)
	for _, path := range []string{NAS(strings.Repeat("n", 31)+"@FA022987", testSeed), Server("2001:db8::1", testSeed), Server(strings.Repeat("a", 200), testSeed)} {
		if len(path) > 15000 || !pattern.MatchString(path) || strings.Contains(path, testSeed) {
			t.Fatal("unexpected symbol")
		}
	}
	for _, bad := range []string{"", "user@", "user@ffff", "user@zzzzzzzz", "user@@0123ABCD", "account:extra", "ümlaut", "a?secret=wrong", "x&issuer=else", strings.Repeat("a", 60)} {
		if NAS(bad, testSeed) != "" {
			t.Error("unexpected label accepted")
		}
	}
	if NAS("alex@11223344", testSeed) == NAS("alex@44332211", testSeed) {
		t.Fatal("distinct appliances share the same label")
	}
	if NAS("alice", testSeed[:31]) != "" || Server("host", "wrong") != "" {
		t.Fatal("invalid secret accepted")
	}
}

func TestModel2Layout(t *testing.T) {
	var p pattern
	p.layout()
	free := 0
	for _, row := range p.fixed {
		for _, fixed := range row {
			if !fixed {
				free++
			}
		}
	}
	if free != 8*total || bch(7, 0x1f25) != 0x7c94 || bch(1, 0x537)^0x5412 != 0x5125 {
		t.Fatal("invalid version or reserved cells", free)
	}
	if render("ZSLM-NAS", strings.Repeat("x", dataBytes), testSeed) != "" {
		t.Fatal("oversized payload")
	}
}
