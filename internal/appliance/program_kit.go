package appliance

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/version"
)

const (
	MaxProgramUpload int64 = 128 << 20
	maxProgramDeb    int64 = 48 << 20
	programKey             = "/etc/zslm-nas/release.pub"
	programNamespace       = "zslm-nas.release.v1"
)

var (
	errSigner    = errors.New("未设置信任的发布公钥或密钥无效。请在管理员终端核对独立渠道提供的公钥与指纹")
	errKit       = errors.New("需要同一发行版的安装包、SHA256SUMS 和 SHA256SUMS.sig")
	errSignature = errors.New("发行清单签名不匹配，已拒绝安装")
	errBuild     = errors.New("候选包的名称、架构、版本或构建信息无效")
	errOrder     = errors.New("只允许更高版本或同一版本中源码不同、时间更晚的构建")
	kitName      = regexp.MustCompile(`^zslm-nas-((?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5}))-install-amd64\.tar\.gz$`)
)

// Pin one plain Ed25519 key. Do not accept an allowed_signers file, options,
// wildcards, certificates, host keys discovered on the network or private keys.
func releaseKey(b []byte) (key, fingerprint string, err error) {
	line := strings.TrimSpace(string(b))
	words := strings.Fields(line)
	if len(b) > 4096 || strings.ContainsAny(line, "\x00\r\n") || len(words) < 2 || words[0] != "ssh-ed25519" {
		return "", "", errSigner
	}
	blob, e := base64.StdEncoding.Strict().DecodeString(words[1])
	if e != nil || len(blob) != 51 || !bytes.HasPrefix(blob, []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")) {
		return "", "", errSigner
	}
	sum := sha256.Sum256(blob)
	return "ssh-ed25519 " + words[1], "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

func TrustRelease(in io.Reader, expected string) error {
	if os.Geteuid() != 0 || !Enabled() {
		return os.ErrPermission
	}
	b, e := io.ReadAll(io.LimitReader(in, 4097))
	if e != nil {
		return e
	}
	key, pin, e := releaseKey(b)
	if e != nil || expected != pin {
		return errSigner
	}
	m := New()
	lock, e := m.exclusive()
	if e != nil {
		return e
	}
	defer lock.Close()
	return secure.Replace(programKey, []byte(key+"\n"))
}

// RevokeRelease removes only the local release signer, while sharing the
// same maintenance lock as key installation and the package worker.
func RevokeRelease() error {
	if os.Geteuid() != 0 || !Enabled() {
		return os.ErrPermission
	}
	return New().revokeRelease()
}

func (m *Engine) revokeRelease() error {
	lock, err := m.exclusive()
	if err != nil {
		return err
	}
	defer lock.Close()
	filename := m.path(programKey)
	if err := os.Remove(filename); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(filename))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (m *Engine) signer() (string, string, error) {
	f, e := os.OpenFile(m.path(programKey), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", "", errSigner
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return "", "", errSigner
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil {
		return "", "", errSigner
	}
	return releaseKey(b)
}

type ProgramFiles interface {
	PrepareProgram(context.Context, string, string, io.Reader) (ProgramPreview, error)
}
type ProgramPreview struct {
	ID        string    `json:"id"`
	Version   string    `json:"version"`
	Build     string    `json:"build"`
	At        string    `json:"at"`
	Revision  string    `json:"revision"`
	Source    string    `json:"source"`
	Signer    string    `json:"signer"`
	SHA256    string    `json:"sha256"`
	DebSHA256 string    `json:"debSHA256"`
	Expires   time.Time `json:"expires"`
}

// Multipart names and filenames never become local paths. No decompression
// or package parser is used until the complete upload has been authenticated.
func receiveProgram(ctx context.Context, dir, contentType string, body io.Reader) (string, error) {
	media, params, e := mime.ParseMediaType(contentType)
	if e != nil || media != "multipart/form-data" || len(params["boundary"]) < 1 || len(params["boundary"]) > 70 {
		return "", errKit
	}
	left := &io.LimitedReader{R: body, N: MaxProgramUpload + 1}
	archiveName := ""
	parts := multipart.NewReader(left, params["boundary"])
	wanted := map[string]int64{"kit": MaxProgramUpload - 32768, "SHA256SUMS": 16384, "SHA256SUMS.sig": 8192}
	for {
		p, e := parts.NextRawPart()
		if e == io.EOF {
			break
		}
		if e != nil || ctx.Err() != nil {
			return "", errKit
		}
		key := p.FormName()
		cap, ok := wanted[key]
		if !ok || p.Header.Get("Content-Transfer-Encoding") != "" {
			return "", errKit
		}
		delete(wanted, key)
		name := p.FileName()
		if key == "kit" {
			if !kitName.MatchString(name) {
				return "", errKit
			}
			archiveName = name
		} else if key != name {
			return "", errKit
		}
		f, e := os.OpenFile(filepath.Join(dir, key), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			return "", e
		}
		n, copyErr := io.Copy(f, io.LimitReader(p, cap+1))
		closeErr := f.Close()
		if n < 1 || n > cap || copyErr != nil || closeErr != nil {
			return "", errKit
		}
	}
	if len(wanted) != 0 || left.N == 0 {
		return "", errKit
	}
	return archiveName, nil
}

func manifestHash(data []byte, name string) (string, error) {
	var wanted string
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		sum, file, ok := strings.Cut(line, "  ")
		if !ok || !secure.Hex(sum, 32) || file == "" || strings.ContainsAny(file, "/\\\n\r\t ") {
			return "", errKit
		}
		if file == name {
			if wanted != "" {
				return "", errKit
			}
			wanted = sum
		}
	}
	if wanted == "" {
		return "", errKit
	}
	return wanted, nil
}

func hashProgramFile(file string, limit int64) (string, error) {
	f, e := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit {
		return "", errKit
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, limit+1)); e != nil || n != st.Size() {
		return "", errKit
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func unpackDeb(dir, name, number string) error {
	f, e := os.Open(filepath.Join(dir, "kit"))
	if e != nil {
		return e
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		return errKit
	}
	defer gz.Close()
	expanded := &io.LimitedReader{R: gz, N: 256 << 20}
	tr := tar.NewReader(expanded)
	folder := strings.TrimSuffix(name, ".tar.gz")
	target := folder + "/zslm-nas_" + number + "_amd64.deb"
	found := false
	for i := 0; i < 2048; i++ {
		h, e := tr.Next()
		if e == io.EOF {
			if !found {
				return errKit
			}
			if _, e = io.Copy(io.Discard, expanded); e != nil || expanded.N <= 0 {
				return errKit
			}
			return nil
		}
		if e != nil {
			return errKit
		}
		file := strings.TrimSuffix(h.Name, "/")
		if path.Clean(file) != file || !strings.HasPrefix(file, folder+"/") && file != folder ||
			h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return errKit
		}
		if h.Name != target {
			continue
		}
		if found || h.Size <= 0 || h.Size > maxProgramDeb || h.Typeflag != tar.TypeReg {
			return errKit
		}
		dst, e := os.OpenFile(filepath.Join(dir, "candidate.deb"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		n, copyErr := io.Copy(dst, tr)
		if e = errors.Join(copyErr, dst.Close()); e != nil || n != h.Size {
			return errKit
		}
		found = true
	}
	return errKit
}

func (m *Engine) authenticateProgram(ctx context.Context, dir, name string) (ProgramPreview, error) {
	var info ProgramPreview
	match := kitName.FindStringSubmatch(name)
	if len(match) != 2 {
		return info, errKit
	}
	key, pin, e := m.signer()
	if e != nil {
		return info, e
	}
	sums, e := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if e != nil || len(sums) > 16384 {
		return info, errKit
	}
	allowed := filepath.Join(dir, "allowed_signers")
	if e = secure.Replace(allowed, []byte("zslm-nas "+key+"\n")); e != nil {
		return info, e
	}
	_, e = m.run(ctx, 10*time.Second, bytes.NewReader(sums), "/usr/bin/ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "zslm-nas", "-n", programNamespace, "-s", filepath.Join(dir, "SHA256SUMS.sig"))
	if e != nil {
		return info, errSignature
	}
	want, e := manifestHash(sums, name)
	if e != nil {
		return info, e
	}
	hash, e := hashProgramFile(filepath.Join(dir, "kit"), MaxProgramUpload)
	if e != nil || hash != want {
		return info, errors.New("安装包与已签名清单不一致")
	}
	if e = unpackDeb(dir, name, match[1]); e != nil {
		return info, e
	}
	deb := filepath.Join(dir, "candidate.deb")
	debSum, e := hashProgramFile(deb, maxProgramDeb)
	if e != nil {
		return info, e
	}
	out, e := m.quick(ctx, "/usr/bin/dpkg-deb", "--show", "--showformat=${Package}\\n${Version}\\n${Architecture}\\n${X-ZSLM-Build}\\n", deb)
	fields := strings.Split(strings.TrimSpace(out), "\n")
	if e != nil || len(fields) != 4 || fields[0] != "zslm-nas" || fields[1] != match[1] || fields[2] != "amd64" {
		return info, errBuild
	}
	build, ok := version.Parse(fields[3])
	if !ok {
		return info, errBuild
	}
	info = ProgramPreview{Version: fields[1], Build: build.ID, At: build.At, Revision: build.Revision, Source: build.Source, Signer: pin, SHA256: hash, DebSHA256: debSum}
	return info, nil
}
