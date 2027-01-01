// Package v2 implements the GNAPP/2 wire format. Packages contain exactly
// one signed canonical manifest and one bounded Linux/amd64 static program.
// They cannot supply archive paths, systemd units, hooks or dependencies.
package v2

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/gnapp"
)

const (
	Magic       = "GNAPP\x00\x02\n"
	Platform    = "linux-amd64"
	Entry       = "stdio-json-v2"
	MaxManifest = 12 << 10
	MaxProgram  = 24 << 20
	MaxBundle   = MaxManifest + MaxProgram + len(Magic) + 4 + ed25519.SignatureSize
	MaxCatalog  = 384 << 10
	MaxConfig   = 512 << 10
)

var (
	ErrPackage = errors.New("无效的 GNAPP v2 包、签名、平台或资源声明")
	ErrCatalog = errors.New("应用目录格式、签名或有效期不符")
	Release    = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(-rc\.([1-9][0-9]{0,3}))?$`)
	digest     = regexp.MustCompile("^[a-f0-9]{64}$")
)

func ID(id string) bool {
	return gnapp.ID.MatchString(id) && !strings.HasPrefix(id, "gn-") && !strings.HasPrefix(id, "sys-") && !strings.HasSuffix(id, "-") && id != "autotask"
}
func validText(s string, n int) bool {
	return len(s) > 0 && len(s) <= n && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}
func VersionCompare(a, b string) int {
	parts := func(v string) []int {
		x := Release.FindStringSubmatch(v)
		if x == nil {
			return []int{-1}
		}
		res := make([]int, 4)
		for i := 0; i < 3; i++ {
			res[i], _ = strconv.Atoi(x[i+1])
		}
		if x[5] == "" {
			res[3] = 10000
		} else {
			res[3], _ = strconv.Atoi(x[5])
		}
		return res
	}
	return slices.Compare(parts(a), parts(b))
}

type Permission struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}
type Resources struct {
	ConfigKiB  int `json:"configKiB"`
	MemoryMiB  int `json:"memoryMiB"`
	CPUPercent int `json:"cpuPercent"`
	Tasks      int `json:"tasks"`
}
type Manifest struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Version     string       `json:"version"`
	Summary     string       `json:"summary"`
	Publisher   string       `json:"publisher"`
	Minimum     string       `json:"minimum"`
	Schema      int          `json:"schema"`
	Permissions []Permission `json:"permissions"`
	Resources   Resources    `json:"resources"`
	Platform    string       `json:"platform"`
	Entry       string       `json:"entry"`
	Key         string       `json:"key"`
	Bytes       int64        `json:"bytes"`
	SHA256      string       `json:"sha256"`
}

func (m Manifest) Allows(n string) bool {
	return slices.ContainsFunc(m.Permissions, func(p Permission) bool { return p.Name == n })
}
func (m Manifest) Valid() bool {
	r := m.Resources
	if !ID(m.ID) || !Release.MatchString(m.Version) || !Release.MatchString(m.Minimum) || strings.Contains(m.Minimum, "-") || m.Schema < 1 || m.Schema > 65535 ||
		!validText(m.Name, 80) || !validText(m.Summary, 512) || !validText(m.Publisher, 96) || m.Platform != Platform || m.Entry != Entry ||
		m.Bytes < 64 || m.Bytes > MaxProgram || gnapp.Fingerprint(m.Key) == "" || !digest.MatchString(m.SHA256) ||
		r.ConfigKiB < 16 || r.ConfigKiB > MaxConfig/1024 || r.MemoryMiB < 64 || r.MemoryMiB > 256 || r.CPUPercent < 5 || r.CPUPercent > 100 || r.Tasks < 8 || r.Tasks > 48 || m.Permissions == nil || len(m.Permissions) > 10 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range m.Permissions {
		switch p.Name {
		case "list", "read", "create", "modify", "trash", "http", "https", "tcp", "notify", "background":
		default:
			return false
		}
		if seen[p.Name] || !validText(p.Reason, 240) {
			return false
		}
		seen[p.Name] = true
	}
	return (!seen["read"] || seen["list"]) && (!(seen["modify"] || seen["trash"]) || seen["read"])
}
func pub(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}
func Pack(m Manifest, program []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || len(program) > MaxProgram || gnapp.Executable(program) != nil {
		return nil, ErrPackage
	}
	m.Key = pub(key)
	m.Bytes = int64(len(program))
	m.SHA256 = gnapp.Hash(program)
	m.Platform = Platform
	m.Entry = Entry
	if m.Permissions == nil {
		m.Permissions = []Permission{}
	}
	if !m.Valid() {
		return nil, ErrPackage
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > MaxManifest {
		return nil, ErrPackage
	}
	data := binary.BigEndian.AppendUint32([]byte(Magic), uint32(len(raw)))
	data = append(data, raw...)
	data = append(data, ed25519.Sign(key, data)...)
	return append(data, program...), nil
}
func canonical(b []byte, v any) bool {
	if json.Unmarshal(b, v) != nil {
		return false
	}
	out, e := json.Marshal(v)
	return e == nil && bytes.Equal(out, b)
}
func Read(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, ErrPackage
	}
	b, e := io.ReadAll(io.LimitReader(r, int64(MaxBundle)+1))
	if e != nil || len(b) > MaxBundle {
		return nil, ErrPackage
	}
	return b, nil
}
func Verify(data []byte) (Manifest, []byte, error) {
	var m Manifest
	offset := len(Magic) + 4
	if len(data) < offset+64 || len(data) > MaxBundle || string(data[:len(Magic)]) != Magic {
		return m, nil, ErrPackage
	}
	size := int(binary.BigEndian.Uint32(data[len(Magic):offset]))
	stop := offset + size
	if size <= 0 || size > MaxManifest || stop+ed25519.SignatureSize > len(data) || !canonical(data[offset:stop], &m) || !m.Valid() {
		return Manifest{}, nil, ErrPackage
	}
	key, err := gnapp.Public(m.Key)
	body := data[stop+ed25519.SignatureSize:]
	if err != nil || !ed25519.Verify(key, data[:stop], data[stop:stop+ed25519.SignatureSize]) || int64(len(body)) != m.Bytes || gnapp.Hash(body) != m.SHA256 || gnapp.Executable(body) != nil {
		return Manifest{}, nil, ErrPackage
	}
	return m, body, nil
}

type Offer struct {
	Manifest Manifest `json:"manifest"`
	Digest   string   `json:"digest"`
	Size     int      `json:"size"`
	Notes    string   `json:"notes,omitempty"`
}

func (o Offer) File() string { return o.Manifest.ID + "/" + o.Manifest.Version + ".gnapp" }
func (o Offer) Matches(m Manifest, b []byte) bool {
	a, x := json.Marshal(o.Manifest)
	c, y := json.Marshal(m)
	return x == nil && y == nil && bytes.Equal(a, c) && len(b) == o.Size && gnapp.Hash(b) == o.Digest
}

type Catalog struct {
	Schema          int      `json:"schema"`
	Serial          uint64   `json:"serial"`
	Issued          int64    `json:"issued"`
	Expires         int64    `json:"expires"`
	Key             string   `json:"key"`
	Items           []Offer  `json:"items"`
	RevokedKeys     []string `json:"revokedKeys,omitempty"`
	RevokedPackages []string `json:"revokedPackages,omitempty"`
}
type signed struct {
	Catalog   Catalog `json:"catalog"`
	Signature string  `json:"signature"`
}

func (c Catalog) valid(now time.Time) bool {
	if c.Schema != 2 || c.Serial == 0 || c.Serial > 1<<53-1 || c.Issued <= 0 || c.Issued > now.Unix()+300 || c.Expires <= now.Unix() || c.Expires <= c.Issued || c.Expires-c.Issued > 90*86400 || len(c.Items) > 256 || len(c.RevokedKeys)+len(c.RevokedPackages) > 256 {
		return false
	}
	deny := map[string]bool{}
	for _, s := range append(slices.Clone(c.RevokedKeys), c.RevokedPackages...) {
		if !digest.MatchString(s) || deny[s] {
			return false
		}
		deny[s] = true
	}
	seen := map[string]bool{}
	for _, o := range c.Items {
		if !o.Manifest.Valid() || o.Manifest.Key == c.Key || !digest.MatchString(o.Digest) || o.Size <= int(o.Manifest.Bytes) || o.Size > MaxBundle || seen[o.File()] || deny[o.Digest] || deny[gnapp.Fingerprint(o.Manifest.Key)] || o.Notes != "" && !validText(o.Notes, 800) {
			return false
		}
		seen[o.File()] = true
	}
	return true
}
func (c Catalog) message() []byte {
	b, _ := json.Marshal(c)
	return append([]byte("GNAPP-CATALOG-v2\x00"), b...)
}
func SignCatalog(c Catalog, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrCatalog
	}
	c.Key = pub(key)
	c.Schema = 2
	if c.Items == nil {
		c.Items = []Offer{}
	}
	if !c.valid(now) {
		return nil, ErrCatalog
	}
	sig := ed25519.Sign(key, c.message())
	b, e := json.Marshal(signed{c, base64.StdEncoding.EncodeToString(sig)})
	if e != nil || len(b) > MaxCatalog {
		return nil, ErrCatalog
	}
	return b, nil
}
func VerifyCatalog(data []byte, trusted string, now time.Time) (Catalog, error) {
	var s signed
	if len(data) > MaxCatalog || !canonical(data, &s) || s.Catalog.Key != trusted || !s.Catalog.valid(now) {
		return Catalog{}, ErrCatalog
	}
	key, e := gnapp.Public(trusted)
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Signature)
	if e != nil || err != nil || base64.StdEncoding.EncodeToString(sig) != s.Signature || !ed25519.Verify(key, s.Catalog.message(), sig) {
		return Catalog{}, ErrCatalog
	}
	return s.Catalog, nil
}
