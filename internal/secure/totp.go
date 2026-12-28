package secure

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // RFC 6238 compatibility with authenticator apps.
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"time"
)

func NewSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func ValidSecret(secret string) bool {
	if len(secret) != 32 {
		return false
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	return err == nil && len(b) == 20
}

func code(secret string, step int64) string {
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil || len(b) != 20 {
		return ""
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	h := hmac.New(sha1.New, b)
	h.Write(counter[:])
	sum := h.Sum(nil)
	n := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[n:])&0x7fffffff)%1000000)
}

func VerifyCode(secret, input string, last int64, now time.Time) (int64, bool) {
	if len(input) != 6 {
		return 0, false
	}
	step := now.Unix() / 30
	for _, n := range []int64{step, step - 1, step + 1} {
		if n > last && Same(code(secret, n), input) {
			return n, true
		}
	}
	return 0, false
}
