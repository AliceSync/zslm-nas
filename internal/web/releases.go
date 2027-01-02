package web

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/version"
)

// Query metadata only. Asset URLs, Markdown, HTML and executable content from
// release records are never rendered or fetched. The repository also has a
// separate sequence of cloud releases, so /releases/latest is insufficient.
const releaseRepo = "AliceSync/zslm-nas"
const releaseEndpoint = "https://api.github.com/repos/" + releaseRepo + "/releases?per_page=100"
const releaseBase = "https://github.com/" + releaseRepo + "/releases/tag/v"
const releaseLimit = 4 << 20

type releaseVersions struct {
	Latest     string `json:"latest,omitempty"`
	Installer  string `json:"installer,omitempty"`
	BuildStamp string `json:"buildStamp,omitempty"`
}

type releaseSnapshot struct {
	releaseVersions
	Checked  time.Time `json:"checked,omitzero"`
	Verified time.Time `json:"verified,omitzero"`
	Problem  string    `json:"problem,omitempty"`
}
type releaseView struct {
	releaseSnapshot
	Current      string `json:"current"`
	LatestBuild  string `json:"latestBuild,omitempty"`
	Available    bool   `json:"available"`
	Running      bool   `json:"running"`
	URL          string `json:"url,omitempty"`
	InstallerURL string `json:"installerURL,omitempty"`
}
type releases struct {
	mu      sync.Mutex
	running bool
	result  releaseSnapshot
	fetch   func(context.Context, netcfg.Profile) (releaseVersions, error)
}

func semver(number string) ([3]int, bool) {
	var arr [3]int
	if len(number) > 29 {
		return arr, false
	}
	parts := strings.Split(number, ".")
	if len(parts) != 3 {
		return arr, false
	}
	for i, v := range parts {
		n, e := strconv.Atoi(v)
		if e != nil || n < 0 || n > 999999999 || strconv.Itoa(n) != v {
			return arr, false
		}
		arr[i] = n
	}
	return arr, true
}

type releaseAsset struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Size  int64  `json:"size"`
	URL   string `json:"browser_download_url"`
}

// A newer source-only tag must not hide an older installer update. Require
// both uploads on the very same stable release. Construct links locally.
func installerListed(number string, assets []releaseAsset) bool {
	base := "https://github.com/" + releaseRepo + "/releases/download/v" + number + "/"
	for _, name := range []string{"zslm-nas-" + number + "-install-amd64.tar.gz", "SHA256SUMS"} {
		found := false
		for _, a := range assets {
			if a.Name != name {
				continue
			}
			if found || a.State != "uploaded" || a.Size <= 0 || a.Size >= 1<<31 || a.URL != base+name {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

// Only recognize our own machine-readable footer. Do not render the body
// or use any part of it to authorize, fetch or install an update.
func releaseStamp(body string) string {
	_, line, found := strings.Cut(strings.TrimSpace(body), "<!-- zslm-nas-build=")
	value, closed := strings.CutSuffix(line, " -->")
	if !found || !closed {
		return ""
	}
	b, valid := version.Parse(value)
	if !valid || len(b.Revision) != 40 && len(b.Revision) != 64 {
		return ""
	}
	return value
}

func parseReleases(body io.Reader) (releaseVersions, error) {
	b, e := io.ReadAll(io.LimitReader(body, releaseLimit+1))
	if e != nil || len(b) > releaseLimit {
		return releaseVersions{}, errors.New("发布列表过大或读取失败")
	}
	var rows []struct {
		Tag        string         `json:"tag_name"`
		Body       string         `json:"body"`
		Draft      *bool          `json:"draft"`
		Prerelease *bool          `json:"prerelease"`
		Published  time.Time      `json:"published_at"`
		Assets     []releaseAsset `json:"assets"`
	}
	if json.Unmarshal(b, &rows) != nil || len(rows) > 100 {
		return releaseVersions{}, errors.New("发布列表格式无效")
	}
	var best releaseVersions
	var highest, installer [3]int
	for _, r := range rows {
		if r.Draft == nil || *r.Draft || r.Prerelease == nil || *r.Prerelease || r.Published.IsZero() {
			continue
		}
		number, ok := strings.CutPrefix(r.Tag, "v")
		if !ok {
			continue
		}
		v, ok := semver(number)
		if !ok {
			continue
		}
		if best.Latest == "" || slices.Compare(v[:], highest[:]) > 0 {
			highest, best.Latest = v, number
			best.BuildStamp = releaseStamp(r.Body)
		}
		if (best.Installer == "" || slices.Compare(v[:], installer[:]) > 0) && installerListed(number, r.Assets) {
			installer, best.Installer = v, number
		}
	}
	if best.Latest == "" {
		return releaseVersions{}, errors.New("未找到作死Nas 正式发行版")
	}
	return best, nil
}
func requestReleases(ctx context.Context, transport http.RoundTripper) (releaseVersions, error) {
	client := http.Client{Transport: transport, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseEndpoint, nil)
	if err != nil {
		return releaseVersions{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "zslm-nas-release-check")
	resp, err := client.Do(req)
	if err != nil {
		return releaseVersions{}, errors.New("无法通过已配置的网络与 GitHub 建立安全连接")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return parseReleases(resp.Body)
	case 403, 429:
		return releaseVersions{}, errors.New("GitHub 暂时限制访问，请稍后重试")
	case 404:
		return releaseVersions{}, errors.New("未找到公开仓库 " + releaseRepo)
	default:
		return releaseVersions{}, errors.New("GitHub 发布服务未返回有效结果")
	}
}
func fetchReleases(ctx context.Context, p netcfg.Profile) (releaseVersions, error) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "api.github.com:443" {
				return nil, netcfg.ErrPolicy
			}
			return p.DialRelease(ctx, address)
		},
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
	}
	defer tr.CloseIdleConnections()
	return requestReleases(ctx, tr)
}
func (s *Server) releaseFile() string { return filepath.Join(s.dir, "release-check.json") }
func (s *Server) loadReleases() {
	s.releases.fetch = fetchReleases
	if s.demo {
		return
	}
	var prev releaseSnapshot
	if err := secure.LoadBounded(s.releaseFile(), &prev, 1<<20); err != nil {
		if !os.IsNotExist(err) {
			s.releases.result.Problem = "无法读取上一次版本检查结果"
		}
		return
	}
	latest, ok := semver(prev.Latest)
	if !ok && prev.Latest != "" {
		return
	}
	if v, yes := semver(prev.Installer); prev.Installer != "" && (!ok || !yes || slices.Compare(v[:], latest[:]) > 0) {
		return
	}
	if _, ok := version.Parse(prev.BuildStamp); !ok {
		prev.BuildStamp = ""
	}
	s.releases.result = prev
}
func (r *releases) view() releaseView {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.viewLocked()
}
func (r *releases) viewLocked() releaseView {
	return r.result.asView(version.Current(), r.running)
}

func (s releaseSnapshot) asView(build version.Build, running bool) releaseView {
	out := releaseView{releaseSnapshot: s, Current: Version, Running: running}
	latest, ok := semver(s.Latest)
	current, known := semver(Version)
	if ok && known {
		out.Available = slices.Compare(latest[:], current[:]) > 0
		out.URL = releaseBase + s.Latest
		if candidate, marked := version.Parse(s.BuildStamp); marked {
			out.LatestBuild = candidate.ID
			if s.Latest == Version && s.Installer == Version && version.NewerBuild(build, candidate.At, candidate.Source) {
				out.Available = true
				out.InstallerURL = out.URL
			}
		}
		if v, yes := semver(out.Installer); yes && slices.Compare(v[:], latest[:]) <= 0 && slices.Compare(v[:], current[:]) > 0 {
			out.InstallerURL = releaseBase + out.Installer
		}
	}
	return out
}
func (s *Server) checkReleases(ctx context.Context, automatic bool) releaseView {
	r := &s.releases
	r.mu.Lock()
	delay := 5 * time.Minute
	if automatic {
		// One automatic check per appliance calendar day, including catch-up
		// after the configured time. Manual checks keep their own rate limit.
		now := time.Now()
		if r.result.Checked.In(now.Location()).Format("2006-01-02") == now.Format("2006-01-02") {
			out := r.viewLocked()
			r.mu.Unlock()
			return out
		}
		delay = 6 * time.Hour
	}
	elapsed := time.Since(r.result.Checked)
	if r.running || elapsed >= 0 && elapsed < delay {
		out := r.viewLocked()
		r.mu.Unlock()
		return out
	}
	r.running = true
	result := r.result
	r.mu.Unlock()
	run, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	now := time.Now().UTC()
	result.Checked = now
	var err error
	var version releaseVersions
	if s.demo {
		version = releaseVersions{Latest: Version}
	} else {
		var profile netcfg.Profile
		profile, err = s.networkProfile(run)
		if err != nil {
			err = errors.New("无法读取系统代理和 DNS 配置")
		} else {
			version, err = r.fetch(run, profile.For(netcfg.Release))
		}
	}
	if err != nil {
		result.Problem = err.Error()
	} else {
		result.Verified = now
		result.releaseVersions = version
		result.Problem = ""
	}
	if !s.demo && ctx.Err() == nil {
		if e := secure.Save(s.releaseFile(), result); e != nil {
			result.Problem = "无法保存版本检查结果"
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() == nil {
		r.result = result
	}
	r.running = false
	return r.viewLocked()
}
func (s *Server) releaseAPI(w http.ResponseWriter, r *http.Request, a session) (any, error) {
	if r.Method == http.MethodGet {
		return s.releases.view(), nil
	}
	var in struct{}
	if err := input(w, r, &in); err != nil {
		return nil, err
	}
	if err := s.alive(a); err != nil {
		return nil, err
	}
	out := s.checkReleases(r.Context(), false)
	s.audit.record(a.User, ip(r), "系统 · 作死Nas 版本检查", out.Latest, out.Problem == "")
	return out, nil
}
