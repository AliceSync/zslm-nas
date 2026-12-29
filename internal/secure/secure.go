// Package secure contains shared local persistence and credential primitives.
package secure

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

func Random(bytes int) string {
	b := make([]byte, bytes)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func Digest(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

func Same(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type Password struct {
	Salt       string
	Sum        string
	Iterations int
}

func NewPassword(p string) (Password, error) {
	if !utf8.ValidString(p) || utf8.RuneCountInString(p) < 8 || len(p) > 256 || strings.TrimSpace(p) == "" {
		return Password{}, errors.New("密码至少 8 个字符，最多 256 字节")
	}
	salt := Random(16)
	const rounds = 600000
	key, err := pbkdf2.Key(sha256.New, p, []byte(salt), rounds, 32)
	if err != nil {
		return Password{}, err
	}
	return Password{salt, hex.EncodeToString(key), rounds}, nil
}

// Hex reports whether s is a canonical lowercase hex value of n bytes.
func Hex(s string, n int) bool {
	return n > 0 && len(s) == 2*n && strings.Trim(s, "0123456789abcdef") == ""
}

func (h Password) Valid() bool {
	return h.Iterations >= 600000 && h.Iterations <= 5000000 && Hex(h.Salt, 16) && Hex(h.Sum, 32)
}

func (h Password) Check(p string) bool {
	if !h.Valid() || len(p) > 256 {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, p, []byte(h.Salt), h.Iterations, 32)
	return err == nil && Same(h.Sum, hex.EncodeToString(key))
}

// Replace commits a private file on one filesystem. A failure after rename
// indicates uncertain durability, never a partially encoded JSON file.
func Replace(file string, b []byte) error {
	return persist(file, b, false)
}

// CreateOnce publishes an entire file without replacing an earlier writer.
func CreateOnce(file string, b []byte) error {
	return persist(file, b, true)
}

func persist(file string, b []byte, exclusive bool) error {
	dir := filepath.Dir(file)
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		if exclusive {
			err = os.Link(f.Name(), file)
		} else {
			err = os.Rename(f.Name(), file)
		}
	}
	if err == nil {
		err = d.Sync()
	}
	return err
}

func Save(file string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return Replace(file, append(b, '\n'))
}

// Decode rejects unknown fields and concatenated documents.
func Decode(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return errors.New("只允许一个 JSON 对象")
	}
	return nil
}
func Load(file string, v any) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	return Decode(f, v)
}
