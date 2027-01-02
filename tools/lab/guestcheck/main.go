// Command guestcheck is a non-interactive smoke test for an isolated,
// loopback-forwarded QEMU lab running on a Debian host without Python.
// It never accepts a remote address or a production username.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"os"
	"slices"
	"strings"
	"time"
)

type responseError struct {
	status int
	detail string
}

func (e *responseError) Error() string { return e.detail }

type guest struct {
	origin string
	client *http.Client
	token  string
}

func (g *guest) call(route string, body any, out any) error {
	method := "GET"
	var revision string
	var b []byte
	if v, ok := body.(upload); ok {
		b = v.bytes
		revision = v.revision
		method = "PUT"
	} else if body != nil {
		method = "POST"
		raw, e := json.Marshal(body)
		if e != nil {
			return e
		}
		b = raw
	}
	req, e := http.NewRequest(method, g.origin+"/api/"+route, bytes.NewReader(b))
	if e != nil {
		return e
	}
	req.Header.Set("X-ZSLM-NAS", "1")
	req.Header.Set("Content-Type", "application/json")
	if method == "PUT" {
		if route == "addons/autotask" {
			req.Header.Set("X-Addon-Revision", revision)
			req.Header.Set("X-Addon-Version", "2.2.0-rc.1")
		} else if !strings.HasPrefix(route, "files?") {
			req.Header.Set("X-Store-Revision", revision)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	req.Header.Set("Origin", g.origin)
	req.Header.Set("X-CSRF-Token", g.token)
	res, e := g.client.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	dec := json.NewDecoder(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode != 200 {
		var issue struct{ Error string }
		_ = dec.Decode(&issue)
		return &responseError{res.StatusCode, fmt.Sprintf("%s %s: %d %.140s", method, route, res.StatusCode, issue.Error)}
	}
	return dec.Decode(out)
}
func main() {
	port := flag.Int("port", 26643, "QEMU loopback HTTPS port")
	pin := flag.String("pin", "", "guest certificate SHA-256 from its private console")
	mode := flag.String("case", "status", "setup, status, memory, memory-remove, pool, pool-with-spare, member, reserved, reserved-20, reserved-16, files, firewall, firewall-reboot, firewall-verify, containers, addon-* or shop")
	flag.Parse()
	private, e := os.Stat(".")
	if e != nil || private.Mode().Perm() != 0700 || os.Geteuid() == 0 || *port < 1024 || *port > 65535 || flag.NArg() != 0 {
		log.Fatal("run unprivileged in a dedicated private lab directory")
	}
	hash, e := hex.DecodeString(strings.ReplaceAll(*pin, ":", ""))
	if e != nil || len(hash) != sha256.Size {
		log.Fatal("supply a complete guest fingerprint")
	}
	jar, _ := cookiejar.New(nil)
	g := guest{origin: fmt.Sprintf("https://127.0.0.1:%d", *port), client: &http.Client{Timeout: 2 * time.Minute, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // ephemeral self-signed certificate pinned below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) > 0 {
					have := sha256.Sum256(cs.PeerCertificates[0].Raw)
					if bytes.Equal(hash, have[:]) {
						return nil
					}
				}
				return errors.New("unexpected guest certificate")
			},
		}}}}
	if e = g.run(*mode); e != nil {
		log.Fatal(e)
	}
}

func (g *guest) run(mode string) error {
	var state struct {
		Setup, Managed, Demo     bool
		Version, Role, CSRF, SSH string
	}
	if e := g.call("session", nil, &state); e != nil {
		return e
	}
	if !state.Managed || state.Demo || !strings.HasPrefix(state.Version, "0.9.") {
		return errors.New("expected a managed 0.9.x guest")
	}
	if mode == "setup" {
		if !state.Setup {
			return errors.New("setup already completed")
		}
		f, e := os.OpenFile("guest.password", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = fmt.Fprintln(f, rand.Text())
		if e = errors.Join(e, f.Close()); e != nil {
			return e
		}
	}
	info, e := os.Lstat("guest.password")
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("expected private lab credential")
	}
	raw, e := os.ReadFile("guest.password")
	if e != nil {
		return e
	}
	user := map[string]string{"user": "labadmin", "password": strings.TrimSpace(string(raw))}
	if mode == "setup" {
		key, e := os.ReadFile("guest.key.pub")
		if e != nil {
			return e
		}
		user["publicKey"] = strings.TrimSpace(string(key))
		if e = g.call("setup", user, &state); e != nil {
			return e
		}
		delete(user, "publicKey")
	}
	if e = g.call("login", user, &state); e != nil {
		return e
	}
	g.token = state.CSRF
	if g.token == "" || state.Role != "admin" || state.SSH != "labadmin" {
		return errors.New("unexpected guest identity")
	}
	var inventory struct {
		Disks []struct {
			Name, Serial string
			Size         int64
			Blocked      any
			Mounts       []string
		}
		Volumes []struct{ Name string }
	}
	if e = g.call("host?op=inventory", nil, &inventory); e != nil {
		return e
	}
	verified := false
	for _, disk := range inventory.Disks {
		if disk.Serial == "ZSLMNAS-QEMU-01" && disk.Name == "nvme0n1" && slices.Contains(disk.Mounts, "/") && disk.Blocked != nil {
			verified = true
		}
	}
	if !verified {
		return errors.New("not the isolated QEMU lab")
	}
	fmt.Printf("verified %s guest, %d disks, %d registered volumes\n", state.Version, len(inventory.Disks), len(inventory.Volumes))
	switch mode {
	case "firewall", "firewall-reboot", "firewall-verify":
		return g.firewall(mode)
	case "files":
		return g.files()
	case "reserved":
		return g.reserved(user["password"], 32)
	case "reserved-16":
		return g.reserved(user["password"], 16)
	case "reserved-20":
		return g.reserved(user["password"], 20)
	case "memory", "memory-remove":
		return g.swap(mode == "memory-remove")
	case "addon-run", "addon-off", "addon-files", "addon-install", "addon-verify", "addon-clean", "addon-enable", "addon-disable":
		return g.addon(mode)
	case "shop", "online-shop":
		return g.store(mode == "online-shop")
	case "member":
		if len(inventory.Volumes) != 2 && len(inventory.Volumes) != 3 {
			return errors.New("expected two or three lab volumes")
		}
		return g.member(len(inventory.Volumes))
	case "pool", "pool-with-spare":
		if mode == "pool-with-spare" {
			if len(inventory.Volumes) != 1 || inventory.Volumes[0].Name != "spare" {
				return errors.New("complete the reserved partition test first")
			}
		} else if len(inventory.Volumes) != 0 {
			return errors.New("pool test needs a fresh guest")
		}
		for i, k := range []string{"vda", "vdb"} {
			found := false
			for _, d := range inventory.Disks {
				if d.Name == k && d.Serial == fmt.Sprint("ZSLMNAS-DATA-", i+1) && d.Size == 5<<30 && len(d.Mounts) == 0 && d.Blocked == nil {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("missing blank lab disk %s", k)
			}
		}
		for i, name := range []string{"stone", "lake"} {
			if e := g.create(name, []string{"vda", "vdb"}[i], user["password"]); e != nil {
				return e
			}
		}
		return g.homes(true)
	case "containers", "pull", "pull-unavailable", "run", "foreign", "cancel", "cancel-budget", "docker-arm", "docker-verify", "docker-clean":
		return g.docker(mode)
	case "homes":
		return g.homes(false)
	case "status", "setup":
		return nil
	default:
		return errors.New("unknown lab case")
	}
}

func (g *guest) swap(remove bool) error {
	var d struct {
		Swap struct {
			SizeMiB           int
			Active, Automatic bool
			Token             string
			MemoryTotal       int64
		}
		SystemSpace struct{ Total, Free, Reserved, Available int64 }
	}
	if err := g.call("host?op=swap", nil, &d); err != nil {
		return err
	}
	if s := d.SystemSpace; s.Reserved != 4<<30 || s.Free != s.Reserved+s.Available || s.Total < s.Free || d.Swap.MemoryTotal < 1<<29 || d.Swap.Token == "" {
		return errors.New("unexpected guest space or swap status")
	}
	act := func(a string, size int) error {
		return g.call("host", map[string]any{"request": map[string]any{"op": "swap", "action": a, "token": d.Swap.Token, "sizeMiB": size}}, &d)
	}
	if !remove {
		if d.Swap.SizeMiB != 0 || act("create", 255) == nil {
			return errors.New("unexpected swap or missing unit check")
		}
		free := d.SystemSpace.Free
		if err := act("create", 256); err != nil {
			return err
		}
		if d.Swap.SizeMiB != 256 || d.Swap.Active || free-d.SystemSpace.Free < 250<<20 {
			return errors.New("unexpected allocation")
		}
		if err := act("enable", 0); err != nil {
			return err
		}
	}
	if d.Swap.SizeMiB != 256 || !d.Swap.Active || !d.Swap.Automatic || act("remove", 0) == nil {
		return errors.New("swap not active or removal unguarded")
	}
	if remove {
		if err := act("disable", 0); err != nil {
			return err
		}
		if err := act("remove", 0); err != nil {
			return err
		}
		if d.Swap.Active || d.Swap.Automatic || d.Swap.SizeMiB != 0 {
			return errors.New("swap cleanup failed")
		}
	}
	fmt.Println("verified swap and maintenance budget, active", d.Swap.Active)
	return nil
}

func (g *guest) create(name, disk, password string) error {
	var resp struct {
		Plan struct {
			Disks                []struct{ Name string }
			Level, Phrase, Token string
		}
	}
	fs := "ext4"
	if name == "stone" {
		fs = "xfs"
	}
	if e := g.call("host", map[string]any{"request": map[string]any{"op": "plan", "name": name, "level": "single", "filesystem": fs, "disks": []string{disk}}}, &resp); e != nil {
		return e
	}
	p := resp.Plan
	if p.Level != "single" || len(p.Disks) != 1 || p.Disks[0].Name != disk || !strings.HasPrefix(p.Phrase, "ERASE "+name+" ") || p.Token == "" {
		return errors.New("unexpected plan")
	}
	var done any
	return g.call("host", map[string]any{"request": map[string]any{"op": "commit", "token": p.Token, "confirm": p.Phrase}, "password": password}, &done)
}
func (g *guest) homes(write bool) error {
	type entry struct{ Path string }
	var page struct{ Homes, Items []entry }
	if e := g.call("homes", nil, &page); e != nil {
		return e
	}
	a, b := "/stone/user/labadmin", "/lake/user/labadmin"
	if !slices.Contains(page.Homes, entry{a}) || !slices.Contains(page.Homes, entry{b}) {
		return errors.New("personal roots not present")
	}
	var out any
	if write {
		if e := g.call("files?view=personal", map[string]string{"action": "mkdir", "path": a + "/report"}, &out); e != nil {
			return e
		}
		if e := g.call("files?view=personal", map[string]string{"action": "copy", "path": a + "/report", "to": b + "/report"}, &out); e != nil {
			return e
		}
		if e := g.call("files?view=personal", map[string]string{"action": "mkdir", "path": "/lake/system/report"}, &out); e == nil {
			return errors.New("personal view escaped")
		}
		if e := g.call("homes", nil, &page); e != nil {
			return e
		}
	}
	if !slices.Contains(page.Items, entry{a + "/report"}) || !slices.Contains(page.Items, entry{b + "/report"}) {
		return errors.New("cross-pool duplicate names lost")
	}
	fmt.Println("verified personal view and cross-pool folders")
	return nil
}
