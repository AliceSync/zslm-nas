package main

import (
	"bytes"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AliceSync/zslm-nas/cloud/protocol"
	"github.com/AliceSync/zslm-nas/cloud/server"
)

func TestConfigBoundaries(t *testing.T) {
	defaults := config{Name: "portal.test", AdminName: "localhost:9444", Zone: "devices.test", Listen: ":443", Admin: "127.0.0.1:9444"}
	if e := defaults.check(); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*config){
		func(c *config) { c.Name = "localhost:9443" },
		func(c *config) { c.Zone = "test" },
		func(c *config) { c.Zone = "portal.test" },
		func(c *config) { c.AdminName = "panel.devices.test" },
		func(c *config) { c.Name = "portal.devices.test" },
		func(c *config) { c.Listen = "server.test:443" },
		func(c *config) { c.Admin = c.Listen },
		func(c *config) { c.Admin = "127.0.0.1:0" },
		func(c *config) { c.Admin = "[ff02::1]:9444" },
	} {
		cfg := defaults
		change(&cfg)
		if cfg.check() == nil {
			t.Fatal("accepted invalid configuration", cfg)
		}
	}
}

func TestCLIProvisionCertificateAndRecovery(t *testing.T) {
	if os.Geteuid() == 0 {
		if run(t.Context(), []string{"info", "-state", t.TempDir()}) == nil {
			t.Fatal("root allowed")
		}
		t.Skip("the CLI only supports unprivileged accounts")
	}
	dir := filepath.Join(t.TempDir(), "state")
	invoke := func(ok bool, cmd string, args ...string) string {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		old := os.Stdout
		os.Stdout = w
		defer func() { os.Stdout = old; w.Close() }()
		err = run(t.Context(), append([]string{cmd, "-state", dir}, args...))
		w.Close()
		if (err == nil) != ok {
			t.Fatalf("%s success=%v err=%v", cmd, ok, err)
		}
		data, err := io.ReadAll(r)
		if err != nil || bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Fatal("invalid command output")
		}
		return string(data)
	}
	init := []string{"-name", "portal.test", "-zone", "nas.test"}
	invoke(false, "init", append(init, "-admin", ":9444")...)
	info := invoke(true, "init", init...)
	invoke(false, "init", init...)
	if invoke(true, "info") != info || strings.Count(info, "SHA-256") != 2 {
		t.Fatal("unstable public keys")
	}
	for _, file := range []string{"site.pem", "panel.pem", "config.json", "token.mac", "server.json", "server.initialized", "server.lock"} {
		st, e := os.Lstat(filepath.Join(dir, file))
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			t.Fatal("unsafe file", file, e)
		}
	}
	for _, target := range []string{"site", "panel"} {
		block, more := pem.Decode([]byte(invoke(true, "export-cert", "-target", target)))
		if block == nil || block.Type != "CERTIFICATE" || len(more) != 0 || !strings.Contains(info, protocol.Fingerprint(block.Bytes)) {
			t.Fatal("unexpected exported identity")
		}
	}
	invoke(false, "export-cert", "-target", "private")
	lock, err := server.Open(dir, "nas.test", "443")
	if err != nil {
		t.Fatal(err)
	}
	invoke(false, "backup")
	invoke(false, "certificate", "-self-signed")
	invoke(false, "reset-admin", "-confirm")
	lock.Close()
	invoke(false, "reset-admin")
	invoke(false, "certificate")
	invoke(false, "certificate", "-target", "bad", "-self-signed")
	c, k, err := protocol.SelfSigned(false, "different.test")
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "test.crt"), filepath.Join(dir, "test.key")
	if os.WriteFile(cert, c, 0600) != nil || os.WriteFile(key, k, 0600) != nil {
		t.Fatal("temporary certificate failed")
	}
	invoke(false, "certificate", "-cert", cert, "-key", key)
	if invoke(true, "info") != info {
		t.Fatal("wrong SAN overwrote site certificate")
	}
	after := invoke(true, "certificate", "-self-signed", "-target", "panel")
	if after == info || invoke(true, "info") != after {
		t.Fatal("failed to rotate panel")
	}
	if !strings.Contains(invoke(true, "backup"), `"Format":1`) {
		t.Fatal("backup output")
	}
	invoke(true, "reset-admin", "-confirm")
	for _, file := range []string{"token.mac", "server.json", "server.initialized"} {
		if err := os.Remove(filepath.Join(dir, file)); err != nil {
			t.Fatal(err)
		}
	}
	invoke(false, "backup")
	invoke(false, "init", init...)
}
