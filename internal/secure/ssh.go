package secure

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// PublicKey accepts only a bare OpenSSH Ed25519 key plus optional comment.
// Options, additional lines and all other algorithms are rejected.
func PublicKey(k string) (string, error) {
	if k == "" {
		return "", nil
	}
	parts := strings.Fields(strings.TrimSpace(k))
	if len(parts) >= 2 && parts[0] == "ssh-ed25519" && len(k) <= 512 && !strings.ContainsAny(k, "\r\n\x00") {
		body, e := base64.StdEncoding.Strict().DecodeString(parts[1])
		if e == nil && len(body) == 51 && bytes.Equal(body[:19], []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")) && !bytes.Equal(body[19:], make([]byte, 32)) {
			return "ssh-ed25519 " + parts[1], nil
		}
	}
	return "", errors.New("只接受一条无选项的 OpenSSH Ed25519 公钥")
}

func KeyDigest(raw string) (string, error) {
	k, e := PublicKey(raw)
	if e != nil || k == "" {
		return "", errors.New("请提供一条有效的 OpenSSH Ed25519 公钥")
	}
	wire, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(k, "ssh-ed25519 "))
	if err != nil {
		return "", err
	}
	return Digest(string(wire)), nil
}
func KeyFingerprint(digest string) string {
	b, e := hex.DecodeString(digest)
	if e != nil || len(b) != 32 {
		return ""
	}
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(b)
}
