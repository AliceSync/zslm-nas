// Command cloudcheck only runs inside smoke-cloud.py's disposable Debian
// guest. It takes credentials from the authenticated SSH pipe, never argv.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

type object = map[string]any

type client struct {
	http       *http.Client
	base, csrf string
}

func require(ok bool, msg string) {
	if !ok {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(1)
	}
}
func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func browser(name, local, pin string) *client {
	normalized, e := protocol.CanonicalPin(pin)
	must(e)
	host, _, e := net.SplitHostPort(name)
	must(e)
	require(normalized != "" && strings.HasPrefix(local, "127.0.0.1:"), "guest destination")
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", local)
		},
		// The guest test binds trust to an independently obtained leaf hash.
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 || protocol.Fingerprint(c.PeerCertificates[0].Raw) != normalized {
				return errors.New("unexpected test certificate")
			}
			return protocol.VerifyLeaf(c.PeerCertificates[0], host, false)
		}},
	}
	jar, e := cookiejar.New(nil)
	must(e)
	return &client{http: &http.Client{Transport: tr, Jar: jar, Timeout: 110 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, base: "https://" + name}
}

func (c *client) request(path string, v object) *http.Response {
	method := "GET"
	var data []byte
	if v != nil {
		method = "POST"
		data, _ = json.Marshal(v)
	}
	req, e := http.NewRequest(method, c.base+path, bytes.NewReader(data))
	must(e)
	req.Header.Set("X-ZSLM-NAS", "1")
	req.Header.Set("Origin", c.base)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", c.csrf)
	res, e := c.http.Do(req)
	must(e)
	return res
}

func (c *client) call(path string, v object, expected int) object {
	res := c.request(path, v)
	defer res.Body.Close()
	var result object
	e := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&result)
	if res.StatusCode != expected {
		message, _ := result["error"].(string)
		require(false, fmt.Sprintf("guest %s %s %v expected %v %s", res.Request.Method, path, res.StatusCode, expected, message))
	}
	if expected == 200 {
		must(e)
	}
	if csrf, ok := result["csrf"].(string); ok {
		c.csrf = csrf
	}
	return result
}

func code(secret string) string {
	k, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	must(e)
	m := hmac.New(sha1.New, k)
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()/30)))
	sum := m.Sum(nil)
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[sum[len(sum)-1]&15:])&0x7fffffff)%1000000)
}

func file(name string) string { b, e := os.ReadFile(name); must(e); return string(b) }

// Fetch only our inert fixture. APT keeps its real system proxy policy and
// checks the temporary origin certificate and digest. No repo is added.
func (f *fixture) checkDownloads(lan *client) {
	dir, err := os.MkdirTemp("", "zslm-nas-apt-")
	must(err)
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	dest := dir + "/apt.bin"
	cmd := exec.CommandContext(ctx, "/usr/lib/apt/apt-helper",
		"-o", "Acquire::https::CaInfo=/run/gn-test-resolver.crt", "-o", "Acquire::Retries=0",
		"download-file", "https://"+fileHost+"/apt.bin", dest, "SHA256:"+secure.Digest(aptContent))
	if output, err := cmd.CombinedOutput(); err != nil {
		require(false, "APT fixture transfer failed: "+strings.ReplaceAll(string(output), f.password, "[redacted]"))
	}
	require(f.apt.Load() == 1 && file(dest) == aptContent, "APT fixture or proxy not used")
	fmt.Println("OK apt-helper fetched local data using system proxy settings, verified TLS and SHA-256")
	task := lan.call("/api/downloads", object{"action": "add", "threads": 4, "sha256": secure.Digest(f.sample), "url": "https://" + fileHost + "/sample.bin", "path": samplePath}, 200)
	end := time.Now().Add(90 * time.Second)
	for {
		r := lan.request("/api/downloads", nil)
		var tasks []object
		err = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&tasks)
		r.Body.Close()
		must(err)
		require(r.StatusCode == 200 && len(tasks) == 1 && tasks[0]["id"] == task["id"], "unexpected test task")
		info := tasks[0]
		if info["status"] == "complete" {
			require(info["proxied"] == true && info["connections"] == float64(4) && f.ranges.Load() == 5, "unexpected parallel proxy transfer")
			break
		}
		require(info["status"] == "waiting" || info["status"] == "running", fmt.Sprintf("download did not complete: %v", info["error"]))
		require(time.Now().Before(end), "parallel download timeout")
		time.Sleep(300 * time.Millisecond)
	}
	r := lan.request("/api/content?path="+samplePath, nil)
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(len(f.sample))+1))
	must(err)
	require(r.StatusCode == 200 && string(data) == f.sample, "downloaded file mismatch")
	fmt.Println("OK authenticated proxy, four download workers, five HTTPS ranges, SHA-256 and exact NAS readback")
}

func main() {
	require(os.Geteuid() != 0 && len(os.Args) == 2, "run through tools/lab/smoke-cloud.py")
	serial, err := os.ReadFile("/sys/block/vda/serial")
	if err != nil {
		serial, err = os.ReadFile("/sys/block/vda/device/serial")
	}
	require(err == nil && strings.TrimSpace(string(serial)) == "ZSLMNAS-QEMU-01", "not the disposable system disk")
	if os.Args[1] == "prepare" {
		c, k, e := protocol.SelfSigned(false, "dns.zslmnas.test", fileHost)
		must(e)
		must(secure.CreateOnce("resolver.crt", c))
		must(secure.CreateOnce("resolver.key", k))
		return
	}
	require(os.Args[1] == "verify", "unsupported test")
	var cfg struct{ Account, Web, Public, Panel, NAS string }
	must(secure.Decode(io.LimitReader(os.Stdin, 1024), &cfg))
	lan := browser("127.0.0.1:443", "127.0.0.1:443", cfg.NAS)
	admin := browser("localhost:9444", "127.0.0.1:9444", cfg.Panel)
	login := object{"user": cfg.Account, "password": cfg.Web}
	require(lan.call("/api/login", login, 200)["role"] == "admin", "missing local admin")
	f := fixture{password: secure.Random(16)}
	f.serve()
	original := file("/etc/resolv.conf")
	state := lan.call("/api/system", nil, 200)
	initial := state["settings"].(object)
	policy := object{"dns": "doh", "resolvers": []string{"https://dns.zslmnas.test:19451/dns-query"},
		"hosts": object{"dns.zslmnas.test": []string{"127.0.0.1"}, "proxy.zslmnas.test": []string{"127.0.0.1"}, "mapped.zslmnas.test": []string{"192.0.2.55"}},
		"user":  "lab", "password": f.password, "required": true, "dohProxy": true}
	settings := object{"proxy": "http://proxy.zslmnas.test:19452", "network": policy, "useSystem": true}
	network := func(action string, settings object, trial any) object {
		v := object{"action": action}
		if settings != nil {
			v["settings"] = settings
		}
		if trial != nil {
			v["trialId"] = trial
		}
		return lan.call("/api/system", v, 200)
	}
	tx := network("network", settings, nil)
	require(tx["trialId"] != nil && tx["hasPassword"] == true, "expected redacted network trial")
	b, _ := json.Marshal(tx)
	require(!bytes.Contains(b, []byte(f.password)), "profile leaked")
	for _, path := range []string{"/etc/apt/apt.conf.d/90zslm-nas-proxy", "/etc/environment.d/90-zslm-nas-proxy.conf", "/etc/profile.d/zslm-nas-proxy.sh", "/etc/systemd/system.conf.d/90-zslm-nas-proxy.conf"} {
		s := file(path)
		require(!strings.Contains(s, f.password) && strings.Contains(s, "127.0.0.57:871"), "proxy adapter missing or public secret")
	}
	dump, err := exec.Command("/usr/bin/apt-config", "dump").Output()
	must(err)
	require(bytes.Contains(dump, []byte(`Acquire::https::Proxy "http://127.0.0.57:871/"`)) && !bytes.Contains(dump, []byte(f.password)), "APT did not load the loopback proxy")
	for _, path := range []string{"/var/lib/zslm-nas-agent/netprofile.json", "/var/lib/zslm-nas-server/token.mac", "/var/lib/zslm-nas-server/server.json", "/var/lib/zslm-nas-link/device.key"} {
		_, err := os.ReadFile(path)
		require(errors.Is(err, os.ErrPermission), "non-root login could reach private credentials")
	}
	require(strings.Contains(file("/etc/resolv.conf"), "127.0.0.57"), "resolver not switched")
	for host, ip := range map[string]string{"mapped.zslmnas.test": "192.0.2.55", "probe.zslmnas.test": "192.0.2.44"} {
		out, e := exec.Command("/usr/bin/getent", "ahostsv4", host).Output()
		require(e == nil && strings.HasPrefix(string(out), ip), "guest libc lookup failed for "+host)
	}
	require(f.doh.Load() > 0 && f.answers.Load() > 0, "DoH did not traverse authenticated proxy")
	network("network-keep", nil, tx["trialId"])
	fmt.Println("OK OS resolver, fixed records, HTTPS DNS via authenticated proxy, APT adapter and credentials")
	f.subscribe(lan)
	f.checkDownloads(lan)
	f.awaitNotifications(lan)
	password := secure.Random(24)
	mgmt := func(payload object) object {
		if payload != nil {
			payload["password"] = password
		}
		return admin.call("/api", payload, 200)
	}
	seed := mgmt(nil)["secret"].(string)
	mgmt(object{"action": "setup", "name": "lab", "code": code(seed)})
	mgmt(nil)
	pair := mgmt(object{"action": "create", "name": "guest"})
	id := pair["id"].(string)
	remote := func(op string, extra object) object {
		if op == "" {
			return lan.call("/api/remote", nil, 200)
		}
		args := object{"command": object{"action": op}}
		for k, v := range extra {
			args[k] = v
		}
		return lan.call("/api/remote", args, 200)
	}
	waitFor := func(state string) object {
		version := time.Now().Add(60 * time.Second)
		var snapshot object
		for time.Now().Before(version) {
			snapshot = remote("", nil)
			s := snapshot["link"].(object)
			if s["state"] == state {
				return snapshot
			}
			time.Sleep(time.Second)
		}
		require(false, fmt.Sprintf("failed to reach %s. %v", state, snapshot["link"].(object)["detail"]))
		return nil
	}
	remote("bind", object{"command": object{"action": "bind", "server": relayHost, "id": id, "token": pair["token"], "pin": cfg.Public}})
	pending := waitFor("pending")["link"].(object)
	require(f.links.Load() > 0, "required proxy bypassed")
	mgmt(object{"action": "approve", "id": id, "key": pending["deviceKey"]})
	destination := waitFor("confirm")["link"].(object)
	addr := destination["address"].(string)
	remote("authorize", object{"address": addr})
	now := waitFor("online")
	require(now["active"] == true, "missing relay lease")
	tunnels := f.links.Load()
	portal := browser(relayHost, relayTCP, cfg.Public)
	portal.call("/api", nil, 404)
	resolved := portal.call("/open", object{"access": destination["access"]}, 200)
	require(resolved["url"] == "https://"+addr+"/_relay/enter", "wrong public destination")
	user := browser(addr, relayTCP, now["fingerprint"].(string))
	user.call("/api/overview", nil, 401)
	user.call("/api/content?path="+samplePath, nil, 401)
	user.call("/api/setup", object{}, 403)
	session := user.call("/api/login", login, 200)
	require(session["remote"] == true, "expected a remote login")
	user.call("/api/remote", nil, 403)
	user.call("/api/overview", nil, 200)
	req, e := http.NewRequest("GET", user.base+"/api/content?path="+samplePath, nil)
	must(e)
	req.Header.Set("X-ZSLM-NAS", "1")
	req.Header.Set("Origin", user.base)
	const boundary = 2 << 20
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", boundary-16, boundary+15))
	reply, e := user.http.Do(req)
	must(e)
	part, e := io.ReadAll(io.LimitReader(reply.Body, 33))
	reply.Body.Close()
	must(e)
	require(reply.StatusCode == 206 && string(part) == f.sample[boundary-16:boundary+16] && tunnels == f.links.Load(), "remote range or tunnel mismatch")
	fmt.Println("OK remote Range read across download boundaries after NAS login on the same tunnel")
	mgmt(object{"action": "revoke", "id": id, "token": pair["token"].(string)[:16]})
	waitFor("blocked")
	lan.call("/api/overview", nil, 200)
	remote("forget", nil)
	f.secondStep(lan, login, cfg.NAS)
	fmt.Println("OK systemd link, single mTLS tunnel, portal, remote reauthentication and revocation")
	tx = network("network", initial, nil)
	require(file("/etc/resolv.conf") == original, "did not restore resolver")
	network("network-restore", nil, tx["trialId"])
	require(strings.Contains(file("/etc/resolv.conf"), "127.0.0.57"), "explicit rollback failed")
	tx = network("network", initial, nil)
	network("network-keep", nil, tx["trialId"])
	require(file("/etc/resolv.conf") == original && !strings.Contains(file("/etc/hosts"), "mapped.zslmnas.test"), "cleanup of network overlay failed")
	fmt.Println("OK original resolver and mappings restored")
	// Exercise the real watchdog, with no shortened timeout or wall-clock change.
	// Let an unconfirmed, isolated mapping expire without administrator action.
	pendingTrial := network("network", object{"useSystem": true, "network": object{"hosts": object{"trial.zslmnas.test": []string{"192.0.2.88"}}}}, nil)
	require(pendingTrial["trialId"] != nil && strings.Contains(file("/etc/hosts"), "trial.zslmnas.test"), "missing unconfirmed mapping")
	fmt.Println("Waiting for 120-second network policy rollback")
	stop := time.Now().Add(155 * time.Second)
	for strings.Contains(file("/etc/hosts"), "trial.zslmnas.test") && time.Now().Before(stop) {
		time.Sleep(2 * time.Second)
	}
	state = lan.call("/api/system", nil, 200)
	require(state["trialId"] == nil && file("/etc/resolv.conf") == original && !strings.Contains(file("/etc/hosts"), "trial.zslmnas.test"), "network watchdog failed to restore policy")
	fmt.Println("OK real network timeout restored the previous settings")
}
