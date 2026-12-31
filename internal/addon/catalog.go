// Package addon contains only first-party adapters for explicitly reviewed
// releases. No submitted manifest can register a URL, service, key or path.
package addon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"runtime"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

const Account = "zslm-nas-autotask"
const Unit = "zslm-nas-autotask.service"
const Socket = "/run/zslm-nas-autotask/api.sock"
const Quota int64 = 1 << 30
const MaxBinary = 16 << 20

type Release struct {
	Version      string `json:"version"`
	Channel      string `json:"channel"`
	Bytes        int64  `json:"bytes"`
	SHA256       string `json:"sha256"`
	BinaryBytes  int64  `json:"-"`
	BinarySHA256 string `json:"-"`
	UIHash       string `json:"-"`
}

// See docs/AUTOTASK.md for the reproducible source and UI checks. Adding a
// version is an explicit review, never an automatic trust of a new tag.
var catalog = []Release{
	{Version: "2.2.0-rc.1", Channel: "rc", Bytes: 8799582,
		SHA256:      "c16314009165bb4ca21236f0860c454c31e2ace9ac4b0253c65f5e169cd35ef9",
		BinaryBytes: 9961632, BinarySHA256: "d8be01d2291d5df2df529a3cd4a0a8c721b57120d501f7b139cf4e5e4e6e2a42",
		UIHash: "2f92a8789f26878d7494d0d826779edca1df93e65105fc10b1f546d746710403"},
}

func Releases() []Release {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return nil
	}
	return append([]Release(nil), catalog...)
}

var ErrVersion = errors.New("请选择列表中的已核对版本")
var ErrDigest = errors.New("AutoTask 安装包或标准版程序与已核对的版本不符，已中止")

func Select(version string) (Release, error) {
	for _, v := range Releases() {
		if v.Version == version {
			return v, nil
		}
	}
	return Release{}, ErrVersion
}
func (v Release) base() string { return "AutoTask-" + v.Version + "-linux-amd64" }
func (v Release) url() string {
	return "https://github.com/AliceSync/autotask/releases/download/v" + v.Version + "/" + v.base() + ".tar.gz"
}
func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Identify rechecks the payload on each side of the privilege boundary
// and again under the confined identity before exec.
func Identify(binary []byte) (Release, error) {
	for _, v := range Releases() {
		if int64(len(binary)) == v.BinaryBytes && digest(binary) == v.BinarySHA256 {
			return v, nil
		}
	}
	return Release{}, ErrDigest
}

func Inspect(file string) (Release, error) {
	st, err := os.Lstat(file)
	if err != nil {
		return Release{}, err
	}
	if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > MaxBinary || st.Mode().Perm()&0022 != 0 {
		return Release{}, ErrDigest
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return Release{}, err
	}
	return Identify(b)
}

// No tar member ever reaches a filesystem. Materialize only the single
// reviewed standard Go executable. In particular, never run install scripts.
func unpack(v Release, archive []byte) ([]byte, error) {
	if int64(len(archive)) != v.Bytes || digest(archive) != v.SHA256 {
		return nil, ErrDigest
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, ErrDigest
	}
	defer gz.Close()
	gz.Multistream(false)
	src := &io.LimitedReader{R: gz, N: 48 << 20}
	tree := tar.NewReader(src)
	var bin []byte
	base := v.base()
	for count := 0; ; count++ {
		h, e := tree.Next()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil || count >= 512 || h.Size < 0 || h.Size > MaxBinary || h.Linkname != "" || !strings.HasPrefix(h.Name, base+"/") {
			return nil, ErrDigest
		}
		name := strings.TrimSuffix(h.Name, "/")
		if path.Clean(name) != name || strings.Contains(name, "\\") {
			return nil, ErrDigest
		}
		if h.Typeflag == tar.TypeDir {
			if h.Size != 0 {
				return nil, ErrDigest
			}
			continue
		}
		if h.Typeflag != tar.TypeReg || strings.HasSuffix(h.Name, "/") {
			return nil, ErrDigest
		}
		if name == base+"/bin/autotask" {
			if bin != nil || h.Size != v.BinaryBytes {
				return nil, ErrDigest
			}
			bin, e = io.ReadAll(tree)
			if e != nil || int64(len(bin)) != v.BinaryBytes || digest(bin) != v.BinarySHA256 {
				return nil, ErrDigest
			}
		}
	}
	if _, err = io.Copy(io.Discard, src); err != nil || src.N == 0 || len(bin) == 0 {
		return nil, ErrDigest
	}
	return bin, nil
}

type progressReader struct {
	source   io.Reader
	progress func(int64)
	n        int64
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	r.n += int64(n)
	if r.progress != nil {
		r.progress(r.n)
	}
	return n, err
}
func DecodeArchive(version string, src io.Reader, progress func(int64)) ([]byte, error) {
	v, err := Select(version)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(&progressReader{source: io.LimitReader(src, v.Bytes+1), progress: progress})
	if err != nil || int64(len(b)) != v.Bytes {
		return nil, ErrDigest
	}
	return unpack(v, b)
}
func distributionHost(host string) bool {
	return host == "github.com" || host == "release-assets.githubusercontent.com" || host == "objects.githubusercontent.com"
}
func redirect(req *http.Request, via []*http.Request) error {
	u := req.URL
	if len(via) > 3 || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !distributionHost(u.Host) || u.Host == "github.com" {
		return netcfg.ErrPolicy
	}
	req.Header.Del("Referer")
	return nil
}
func Download(ctx context.Context, profile netcfg.Profile, version string, progress func(int64)) ([]byte, error) {
	v, err := Select(version)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(address)
			if e != nil || !distributionHost(host) || port != "443" {
				return nil, netcfg.ErrPolicy
			}
			return profile.DialRelease(ctx, address)
		},
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 12 * time.Second, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		DisableKeepAlives: true, DisableCompression: true,
	}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 3 * time.Minute, CheckRedirect: redirect}
	req, err := http.NewRequestWithContext(ctx, "GET", v.url(), nil)
	if err != nil {
		return nil, ErrVersion
	}
	req.Header.Set("User-Agent", "zslm-nas-autotask")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("GitHub 安全连接失败，请检查代理、DNS 与系统时间，或使用离线安装包")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("GitHub 未提供该发行包，请稍后重试或使用离线安装包")
	}
	if resp.ContentLength >= 0 && resp.ContentLength != v.Bytes {
		return nil, ErrDigest
	}
	return DecodeArchive(version, resp.Body, progress)
}
