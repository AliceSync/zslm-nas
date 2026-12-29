package protocol

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestAuthorityAndOrigin(t *testing.T) {
	for input, want := range map[string][2]string{
		"  Relay.Test ":      {"relay.test:443", "https://relay.test"},
		"192.0.2.1:8443":     {"192.0.2.1:8443", "https://192.0.2.1:8443"},
		"2001:db8::5":        {"[2001:db8::5]:443", "https://[2001:db8::5]"},
		"[2001:db8::5]":      {"[2001:db8::5]:443", "https://[2001:db8::5]"},
		"[2001:db8::5]:9443": {"[2001:db8::5]:9443", "https://[2001:db8::5]:9443"},
	} {
		got, err := Authority(input)
		if err != nil || got != want[0] || URL(got) != want[1] || !Matches(strings.TrimPrefix(want[1], "https://"), got) {
			t.Fatal(input, got, err)
		}
	}
	for _, v := range []string{"", "https://relay.test", "user@relay.test", "a/b", "relay.test#host", "*.relay.test", "[example.org]", "[127.0.0.1]:443", "relay.test:00443", "relay.test:+80", "relay.test:", "[fe80::1%eth0]", "[::]", "224.0.0.1", "0.0.0.0", "127.1", "relay.test\n.test", "abc..test"} {
		if _, err := Authority(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
	if Matches(" relay.test", "relay.test:443") || Matches("relay.test:8443", "relay.test:443") {
		t.Fatal("accepted invalid HTTP authority")
	}
}

func TestStrictProfileAndIdentity(t *testing.T) {
	c, k, err := SelfSigned(false, "relay.test", "192.0.2.5")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pair.Leaf
	if VerifyLeaf(leaf, "relay.test", false) != nil || VerifyLeaf(leaf, "192.0.2.5", false) != nil || VerifyLeaf(leaf, "else.test", false) == nil || VerifyLeaf(leaf, "", true) == nil {
		t.Fatal("identity, SAN or purpose")
	}
	for _, mutate := range []func(*x509.Certificate){
		func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) },
		func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) },
		func(c *x509.Certificate) { c.IsCA = true },
		func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign },
	} {
		bad := *leaf
		mutate(&bad)
		if VerifyLeaf(&bad, "relay.test", false) == nil {
			t.Fatal("accepted invalid leaf")
		}
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, NegotiatedProtocol: "h2", PeerCertificates: []*x509.Certificate{leaf}}
	if !Strict(state) {
		t.Fatal("valid profile")
	}
	for _, mutate := range []func(*tls.ConnectionState){
		func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		func(s *tls.ConnectionState) { s.CurveID = tls.X25519 },
		func(s *tls.ConnectionState) { s.NegotiatedProtocol = "http/1.1" },
		func(s *tls.ConnectionState) { s.DidResume = true },
		func(s *tls.ConnectionState) { s.PeerCertificates = nil },
	} {
		bad := state
		mutate(&bad)
		if Strict(bad) {
			t.Fatal("accepted fallback")
		}
	}
	fp := Fingerprint(leaf.Raw)
	parts := make([]string, 32)
	for i := range parts {
		parts[i] = fp[2*i : 2*i+2]
	}
	if got, err := CanonicalPin(strings.ToLower(strings.Join(parts, ":"))); err != nil || got != fp {
		t.Fatal(err)
	}
	for _, invalid := range []string{fp[:62], "::::", fp[:2] + ":" + fp[2:], fp + ":", fp[:63] + "Z"} {
		if _, err := CanonicalPin(invalid); err == nil {
			t.Fatal("accepted malformed pin")
		}
	}
	if KeyID(leaf) == fp || !ValidAccess(AccessID()) || ValidAccess(strings.Repeat("0", 26)) {
		t.Fatal("wrong fingerprint or access ID")
	}
}
