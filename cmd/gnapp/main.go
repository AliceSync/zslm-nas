// Command gnapp is an offline signing utility for application developers.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/gnapp"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func save(file string, b []byte, mode os.FileMode) error {
	f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if x := f.Close(); e == nil {
		e = x
	}
	if e != nil {
		_ = os.Remove(file)
	}
	return e
}
func read(path string, n int, private bool) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !s.Mode().IsRegular() || s.Size() > int64(n) {
		return nil, errors.New("请选择未超限的普通文件")
	}
	if private {
		st := s.Sys().(*syscall.Stat_t)
		mode := s.Mode().Perm()
		if mode != 0600 && mode != 0400 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return nil, errors.New("私钥必须由本人所有，使用 0600 或 0400 权限且不能有其他硬链接")
		}
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(n)+1))
	if len(b) > n {
		return nil, gnapp.ErrFormat
	}
	return b, e
}

// Only the six fields authored by the publisher are accepted. Reject
// duplicate keys and case aliases before the tool signs its own canonical
// encoding. Do not silently replace fields supplied by the author.
func loadManifest(data []byte) (gnapp.Manifest, error) {
	var m gnapp.Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, e := dec.Token(); !utf8.Valid(data) || e != nil || tok != json.Delim('{') {
		return m, gnapp.ErrFormat
	}
	fields := map[string]any{"id": &m.ID, "name": &m.Name, "summary": &m.Summary, "version": &m.Version, "publisher": &m.Publisher, "permissions": &m.Permissions}
	for dec.More() {
		token, e := dec.Token()
		key, ok := token.(string)
		target := fields[key]
		if e != nil || !ok || target == nil || dec.Decode(target) != nil || key == "permissions" && m.Permissions == nil {
			return m, gnapp.ErrFormat
		}
		delete(fields, key)
	}
	if tok, e := dec.Token(); e != nil || tok != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return m, gnapp.ErrFormat
	}
	return m, m.Validate()
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "v2" {
		return runV2(args[1:])
	}
	usage := errors.New("gnapp keygen -out publisher.key | pack -key publisher.key -manifest app.json -program service -out app.gnapp | inspect app.gnapp | verify -fingerprint SHA256 -sha256 SHA256 app.gnapp")
	if len(args) < 2 {
		return usage
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	out := fs.String("out", "", "新文件")
	key := fs.String("key", "", "发行者密钥")
	manifest := fs.String("manifest", "", "应用清单")
	program := fs.String("program", "", "静态可执行程序")
	fingerprint := fs.String("fingerprint", "", "独立核实的发行者公钥指纹")
	digest := fs.String("sha256", "", "独立核实的包 SHA-256")
	if e := fs.Parse(args[1:]); e != nil {
		return e
	}
	switch args[0] {
	case "inspect":
		if fs.NArg() != 1 || fs.NFlag() != 0 || len(args) != 2 {
			return usage
		}
	case "verify":
		if fs.NArg() != 1 || fs.NFlag() != 2 || len(*fingerprint) != 64 || len(*digest) != 64 {
			return usage
		}
	case "keygen":
		if fs.NFlag() != 1 || *out == "" || fs.NArg() != 0 {
			return usage
		}
	case "pack":
		if fs.NFlag() != 4 || *out == "" || *manifest == "" || *program == "" || *key == "" || fs.NArg() != 0 {
			return usage
		}
	default:
		return usage
	}
	var b []byte
	switch args[0] {
	case "keygen":
		pub, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return e
		}
		defer clear(k)
		seed := k.Seed()
		defer clear(seed)
		if e = save(*out, seed, 0600); e != nil {
			return e
		}
		p := base64.StdEncoding.EncodeToString(pub)
		fmt.Printf("Ed25519 %s\nSHA-256 %s\n", p, gnapp.Fingerprint(p))
		return nil
	case "pack":
		seed, e := read(*key, ed25519.SeedSize, true)
		if e != nil {
			return e
		}
		defer clear(seed)
		if len(seed) != ed25519.SeedSize {
			return gnapp.ErrFormat
		}
		data, e := read(*manifest, gnapp.MaxManifest, false)
		if e != nil {
			return e
		}
		m, e := loadManifest(data)
		if e != nil {
			return e
		}
		body, e := read(*program, gnapp.MaxProgram, false)
		if e != nil {
			return e
		}
		signer := ed25519.NewKeyFromSeed(seed)
		defer clear(signer)
		b, e = gnapp.Pack(m, body, signer)
		if e != nil {
			return e
		}
		if e = save(*out, b, 0644); e != nil {
			return e
		}
	case "inspect", "verify":
		var e error
		b, e = read(fs.Arg(0), gnapp.MaxBundle, false)
		if e != nil {
			return e
		}
	default:
		return usage
	}
	m, programBytes, e := gnapp.Verify(b)
	if e != nil {
		return e
	}
	if args[0] == "verify" {
		if strings.ToLower(*fingerprint) != gnapp.Fingerprint(m.Key) || strings.ToLower(*digest) != gnapp.Hash(b) {
			return errors.New("公钥指纹或应用包摘要不匹配，请停止安装并重新核对来源")
		}
		if err := gnapp.Executable(programBytes); err != nil {
			return err
		}
	}
	pretty, _ := json.MarshalIndent(m, "", "  ")
	fmt.Printf("%s\n发行者 SHA-256 %s\n包 SHA-256 %s\n", pretty, gnapp.Fingerprint(m.Key), gnapp.Hash(b))
	return nil
}
