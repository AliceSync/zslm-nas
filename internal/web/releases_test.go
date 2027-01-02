package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/netcfg"
	"github.com/AliceSync/zslm-nas/internal/version"
)

type releaseRT func(*http.Request) (*http.Response, error)

func (f releaseRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStableReleaseList(t *testing.T) {
	const raw = `[
 {"tag_name":"server-v98.0.0","draft":false,"prerelease":false,"published_at":"2026-12-01T23:45:01Z"},
 {"tag_name":"v0.10.9","draft":false,"prerelease":false,"published_at":"2026-12-01T23:45:01Z","html_url":"http://example.invalid/untrusted","assets":[{"name":"never-fetch"}]},
 {"tag_name":"v0.9.12","draft":false,"prerelease":false,"published_at":"2026-12-01T23:45:01Z"},
 {"tag_name":"v0.90.1-rc1","draft":false,"prerelease":false,"published_at":"2026-12-01T23:45:01Z"},
 {"tag_name":"v5.0.0","draft":true,"prerelease":false,"published_at":"2026-12-01T23:45:01Z"},
 {"tag_name":"v2.0.0","draft":false,"prerelease":true,"published_at":"2026-12-01T23:45:01Z"},
 {"tag_name":"v9.0.0","draft":false,"prerelease":false,"published_at":null}
 ]`
	for _, bad := range []string{"1.00.2", "-1.2.3", "04.2.1", "1.2", "v1.2.3", "01.2.3", "1.2.3-beta", "1.2.3/path", "9999999999.0.0", "2.3.4+"} {
		if _, ok := semver(bad); ok {
			t.Error(bad)
		}
	}
	for _, bad := range []string{"[]", "{}", raw + raw, strings.Repeat(" ", releaseLimit) + raw, `[{"tag_name":"v1.0.0"}]`} {
		if _, err := parseReleases(strings.NewReader(bad)); err == nil {
			t.Error("accepted bad list")
		}
	}
	for _, status := range []int{200, 302, 401, 403, 404, 429, 500} {
		calls := 0
		version, err := requestReleases(t.Context(), releaseRT(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != "GET" || r.URL.String() != releaseEndpoint || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("User-Agent") != "zslm-nas-release-check" {
				t.Error(r.URL, r.Header)
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://elsewhere.invalid/"}}, Body: io.NopCloser(strings.NewReader(raw))}, nil
		}))
		if calls != 1 || (err == nil) != (status == 200) || status == 200 && (version.Latest != "0.10.9" || version.Installer != "") {
			t.Error(status, version, err, calls)
		}
	}
}
func TestCheckReleaseAndSessionBoundPlans(t *testing.T) {
	s, ts, admin := fixture(t, true)
	var count int
	s.releases.fetch = func(context.Context, netcfg.Profile) (releaseVersions, error) {
		count++
		return releaseVersions{Latest: "10.2.4", Installer: "10.1.0"}, nil
	}
	for range 2 {
		result := parse(t, admin.call(200, "POST", "/api/release", map[string]string{}))
		if result["url"] != releaseBase+"10.2.4" || result["available"] != true || result["installerURL"] != releaseBase+"10.1.0" {
			t.Fatal(result)
		}
	}
	if count != 1 {
		t.Fatal("cache", count)
	}
	fresh := Server{dir: s.dir}
	fresh.loadReleases()
	if v := fresh.releases.view(); !v.Available || v.Installer != "10.1.0" {
		t.Fatal("lost update information")
	}
	admin.call(400, "POST", "/api/release", map[string]string{"url": "https://elsewhere.invalid"})
	s.managed = true
	var reply appliance.Status
	decode := func(b []byte) {
		t.Helper()
		reply = appliance.Status{}
		if err := json.Unmarshal(b, &reply); err != nil {
			t.Fatal(err)
		}
	}
	selection := map[string]any{"names": []string{"nano"}}
	decode(admin.call(200, "POST", "/api/system", map[string]any{"action": "package-plan", "selection": selection}))
	p := reply.Report.Plan
	if p == nil || p.ID == "" || !time.Now().Before(p.Until) || p.Owner != "" {
		t.Fatal(reply.Report)
	}
	other := makeBrowser(t, ts)
	other.csrf = parse(t, other.call(200, "POST", "/api/login", credential{User: "tester", Password: testPW}))["csrf"].(string)
	decode(other.call(200, "GET", "/api/system", nil))
	if reply.Report.Plan != nil {
		t.Fatal("plan leaked to another session")
	}
	apply := map[string]string{"action": "package-apply", "planId": p.ID}
	other.call(400, "POST", "/api/system", apply)
	decode(admin.call(200, "POST", "/api/system", apply))
	if reply.Report.Changed != 1 {
		t.Fatal(reply.Report)
	}
	admin.call(400, "POST", "/api/system", apply)
}

func TestInstallerReleaseSelection(t *testing.T) {
	entry := func(version string, names ...string) map[string]any {
		var assets []releaseAsset
		for _, name := range names {
			if name != "SHA256SUMS" {
				name = "zslm-nas-" + version + "-" + name
			}
			assets = append(assets, releaseAsset{Name: name, Size: 100, State: "uploaded", URL: "https://github.com/" + releaseRepo + "/releases/download/v" + version + "/" + name})
		}
		return map[string]any{"tag_name": "v" + version, "draft": false, "prerelease": false, "published_at": "2026-12-01T23:45:01Z", "assets": assets}
	}
	const kit = "install-amd64.tar.gz"
	revision := strings.Repeat("a", 40)
	oldSource := strings.Repeat("b", 64)
	changed := strings.Repeat("c", 64)
	old, _ := version.Parse("1700000001." + revision + "." + oldSource)
	stamp := "1700000002." + revision + "." + changed
	for _, tt := range []struct {
		stamp               string
		installable, expect bool
	}{
		{stamp, true, true},
		{stamp, false, false},
		{"1700000001." + revision + "." + changed, true, false},
		{"1700000000." + revision + "." + changed, true, false},
		{"1700000003." + revision + "." + oldSource, true, false},
		{"1700000003.local." + changed, true, false},
		{"unrecognized", true, false},
	} {
		record := entry(Version, "SHA256SUMS", kit)
		if !tt.installable {
			record = entry(Version, "SHA256SUMS", "source.tar.gz")
		}
		record["body"] = "Review first.\r\n<!-- zslm-nas-build=" + tt.stamp + " -->\r\n"
		raw, e := json.Marshal([]any{record, entry(Version+"-dev.20270101.013000-cccccccccccc.full", "SHA256SUMS", kit)})
		if e != nil {
			t.Fatal(e)
		}
		result, e := parseReleases(strings.NewReader(string(raw)))
		if e != nil {
			t.Fatal(e)
		}
		snap := releaseSnapshot{releaseVersions: result}
		view := snap.asView(old, false)
		if view.Available != tt.expect || (view.InstallerURL != "") != tt.expect || tt.expect && !strings.HasSuffix(view.LatestBuild, "-cccccccccccc") {
			t.Fatal(tt, view)
		}
		if snap.asView(version.Build{}, false).Available {
			t.Fatal("unversioned local build was ordered by date")
		}
	}
	for _, change := range []func([]releaseAsset){
		func(a []releaseAsset) { a[1].URL = "https://example.invalid/kit" },
		func(a []releaseAsset) { a[0].URL += "?path" },
		func(a []releaseAsset) { a[0].State = "new" },
		func(a []releaseAsset) { a[1].Size = 0 },
		func(a []releaseAsset) { a[1].Size = 1 << 31 },
	} {
		r := entry("2.3.4", "SHA256SUMS", kit)
		change(r["assets"].([]releaseAsset))
		data, err := json.Marshal([]any{
			entry("2.4.0", "source.tar.gz", "SHA256SUMS"), r, entry("2.3.3", kit),
			entry("2.3.2", kit, "SHA256SUMS", kit), entry("2.3.1", "SHA256SUMS"), entry("2.03.0", kit, "SHA256SUMS"),
			entry("2.0.10", kit, "SHA256SUMS"), entry("2.0.9", kit, "SHA256SUMS"),
		})
		if err != nil {
			t.Fatal(err)
		}
		v, err := parseReleases(strings.NewReader(string(data)))
		if err != nil || v.Latest != "2.4.0" || v.Installer != "2.0.10" {
			t.Fatal(v, err)
		}
	}
	var r releases
	r.result.Latest = "9.0.0"
	r.result.Installer = Version
	if !r.view().Available || r.view().InstallerURL != "" {
		t.Fatal("offered the current installer as an upgrade")
	}
}
