// Package gnapp is the small, standard-library-only Go SDK for Go NAS apps.
// A bundle contains one signed canonical manifest and one static executable.
// It never contains paths, installation hooks, a package manager or a shell.
package gnapp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	Magic       = "GNAPP\x00\x01\n"
	MaxProgram  = 32 << 20
	MaxManifest = 8192
	MaxBundle   = MaxProgram + MaxManifest + len(Magic) + 4 + ed25519.SignatureSize
	platform    = "linux-amd64"
)

var (
	ID          = regexp.MustCompile("^[a-z][a-z0-9-]{1,19}$")
	version     = regexp.MustCompile("^(0|[1-9][0-9]{0,5})[.](0|[1-9][0-9]{0,5})[.](0|[1-9][0-9]{0,5})$")
	digest      = regexp.MustCompile("^[0-9a-f]{64}$")
	ErrFormat   = errors.New("GNAPP 文件格式、清单或签名无效")
	ErrPlatform = errors.New("应用必须是 Linux amd64 静态可执行程序")
)

type Manifest struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Summary     string   `json:"summary"`
	Publisher   string   `json:"publisher"`
	Permissions []string `json:"permissions"`
	Platform    string   `json:"platform"`
	Bytes       int64    `json:"bytes"`
	SHA256      string   `json:"sha256"`
	Key         string   `json:"key"`
}

func safe(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, func(c rune) bool { return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) })
}
func (m Manifest) Validate() error {
	if !ID.MatchString(m.ID) || strings.HasPrefix(m.ID, "gn-") || strings.HasSuffix(m.ID, "-") || !safe(m.Name, 80) || !version.MatchString(m.Version) || !safe(m.Summary, 512) || !safe(m.Publisher, 100) {
		return ErrFormat
	}
	if len(m.Permissions) > 4 {
		return ErrFormat
	}
	for i, p := range m.Permissions {
		if p != "list" && p != "read" && p != "create" && p != "background" || slices.Contains(m.Permissions[:i], p) {
			return ErrFormat
		}
	}
	if slices.Contains(m.Permissions, "read") && !slices.Contains(m.Permissions, "list") {
		return ErrFormat
	}
	return nil
}

// Newer compares two validated numeric release versions.
func Newer(a, b string) bool {
	if !version.MatchString(a) || !version.MatchString(b) {
		return false
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		c, _ := strconv.Atoi(x[i])
		d, _ := strconv.Atoi(y[i])
		if c != d {
			return c > d
		}
	}
	return false
}
func Hash(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func Public(s string) (ed25519.PublicKey, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrFormat
	}
	return ed25519.PublicKey(b), nil
}
func Fingerprint(key string) string {
	p, e := Public(key)
	if e != nil {
		return ""
	}
	return Hash(p)
}

// The package is signed but we still treat its bytes as hostile. Inspect
// fixed-size ELF64 headers only, never debug/section tables, relocations or
// compressed sections. The loader and systemd sandbox provide separate checks.
func validateELF(body []byte) error {
	if len(body) < 64 || len(body) > MaxProgram || string(body[:4]) != "\x7fELF" || body[4] != byte(elf.ELFCLASS64) || body[5] != byte(elf.ELFDATA2LSB) || body[6] != 1 || body[7] != byte(elf.ELFOSABI_NONE) && body[7] != byte(elf.ELFOSABI_LINUX) {
		return ErrPlatform
	}
	le := binary.LittleEndian
	if elf.Type(le.Uint16(body[16:])) != elf.ET_EXEC || elf.Machine(le.Uint16(body[18:])) != elf.EM_X86_64 || le.Uint32(body[20:]) != 1 || le.Uint16(body[52:]) != 64 || le.Uint16(body[54:]) != 56 {
		return ErrPlatform
	}
	entry, offset := le.Uint64(body[24:]), le.Uint64(body[32:])
	n := uint64(le.Uint16(body[56:]))
	size := uint64(len(body))
	if n == 0 || n > 40 || offset < 64 || offset > size || n*56 > size-offset {
		return ErrPlatform
	}
	code := false
	for i := range n {
		h := body[offset+56*i:]
		typ, flags := elf.ProgType(le.Uint32(h)), elf.ProgFlag(le.Uint32(h[4:]))
		if typ == elf.PT_INTERP || typ == elf.PT_DYNAMIC || typ == elf.PT_GNU_STACK && flags&elf.PF_X != 0 {
			return ErrPlatform
		}
		if typ != elf.PT_LOAD {
			continue
		}
		off, addr, filesz, memsz := le.Uint64(h[8:]), le.Uint64(h[16:]), le.Uint64(h[32:]), le.Uint64(h[40:])
		if flags&elf.PF_X != 0 && flags&elf.PF_W != 0 || filesz > memsz || off > size || filesz > size-off || memsz > 192<<20 || addr+memsz < addr {
			return ErrPlatform
		}
		if flags&elf.PF_X != 0 && entry >= addr && entry-addr < filesz {
			code = true
		}
	}
	if !code {
		return ErrPlatform
	}
	return nil
}
func Pack(m Manifest, program []byte, key ed25519.PrivateKey) ([]byte, error) {
	if e := m.Validate(); e != nil {
		return nil, e
	}
	if e := validateELF(program); e != nil {
		return nil, e
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrFormat
	}
	m.Key = base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	m.Platform = platform
	m.Bytes = int64(len(program))
	m.SHA256 = Hash(program)
	if m.Permissions == nil {
		m.Permissions = []string{}
	}
	data, e := json.Marshal(m)
	if e != nil || len(data) > MaxManifest {
		return nil, ErrFormat
	}
	prefix := binary.BigEndian.AppendUint32([]byte(Magic), uint32(len(data)))
	signed := append(prefix, data...)
	signed = append(signed, ed25519.Sign(key, signed)...)
	return append(signed, program...), nil
}

// Verify performs no extraction or execution. The caller separately checks
// the publisher against the local allow list before admitting the program.
func Verify(b []byte) (Manifest, []byte, error) {
	var m Manifest
	fail := func() (Manifest, []byte, error) { return Manifest{}, nil, ErrFormat }
	start := len(Magic) + 4
	if len(b) < start+ed25519.SignatureSize || len(b) > MaxBundle || string(b[:len(Magic)]) != Magic {
		return fail()
	}
	n := int(binary.BigEndian.Uint32(b[len(Magic):start]))
	if n == 0 || n > MaxManifest || start+n+ed25519.SignatureSize > len(b) {
		return fail()
	}
	data := b[start : start+n]
	if json.Unmarshal(data, &m) != nil || m.Validate() != nil || m.Platform != platform || !digest.MatchString(m.SHA256) || m.Permissions == nil {
		return fail()
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(canonical, data) {
		return fail()
	}
	key, e := Public(m.Key)
	if e != nil {
		return fail()
	}
	sig := b[start+n : start+n+ed25519.SignatureSize]
	if !ed25519.Verify(key, b[:start+n], sig) {
		return fail()
	}
	program := b[start+n+ed25519.SignatureSize:]
	if int64(len(program)) != m.Bytes || len(program) > MaxProgram || Hash(program) != m.SHA256 {
		return fail()
	}
	return m, program, nil
}

// Executable performs a platform check only after authorization by the host.
// Treat platform checks as compatibility checks, never as proof of trust.
func Executable(program []byte) error { return validateELF(program) }
func Read(r io.Reader) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, int64(MaxBundle)+1))
	if e != nil {
		return nil, e
	}
	if len(b) > MaxBundle {
		return nil, fmt.Errorf("应用包超出 %d MiB 程序上限", MaxProgram>>20)
	}
	return b, nil
}
