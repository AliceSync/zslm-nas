//go:build linux && amd64 && wifilab

package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Only for a disposable Debian QEMU guest with two mac80211_hwsim radios.
// Never change a real wireless interface or start a physical access point.
func TestVirtualWiFi(t *testing.T) {
	if os.Geteuid() != 0 || read("/sys/class/dmi/id/sys_vendor") != "QEMU" {
		t.Fatal("dedicated QEMU guest required")
	}
	for _, cmd := range []string{"ip", "iw", "hostapd", "wpa_supplicant", "wpa_cli"} {
		if _, err := exec.LookPath(cmd); err != nil {
			t.Fatal(err)
		}
	}
	for _, dev := range []string{"wlan0", "wlan1"} {
		path, err := filepath.EvalSymlinks("/sys/class/net/" + dev + "/device/driver")
		if err != nil || filepath.Base(path) != "mac80211_hwsim" {
			t.Fatal("only simulated radios are allowed")
		}
	}
	if err := os.Mkdir(live, 0700); err != nil {
		t.Fatal("use a fresh VM with no active installer")
	}
	defer os.Remove(live)
	var station nic
	for _, c := range cards() {
		if c.Name == "wlan1" && c.Wireless {
			station = c
		}
	}
	if station.Name == "" {
		t.Fatal("wireless NIC not detected")
	}
	ssid := "作死Nas 无线网络"
	phrase := rand.Text()
	apConf := fmt.Sprintf("interface=wlan0\ndriver=nl80211\nssid2=%x\nhw_mode=g\nchannel=6\nwpa=2\nwpa_passphrase=%s\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\n", ssid, phrase)
	file := filepath.Join(t.TempDir(), "ap.conf")
	if err := secret(file, apConf); err != nil {
		t.Fatal(err)
	}
	ap := exec.Command("hostapd", file)
	if err := ap.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ap.Process.Kill(); _ = ap.Wait() }()
	found := false
	for range 5 {
		time.Sleep(time.Second)
		list, err := scan(station)
		if err != nil {
			t.Log(err)
		}
		if err == nil && slices.Contains(list, ssid) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("UTF-8 test SSID not discovered")
	}
	t.Log("virtual NIC and UTF-8 SSID detected")
	n := network{Card: station, SSID: ssid}
	key, err := connect(n, phrase)
	if err != nil {
		t.Fatal(err)
	}
	defer disconnect(station)
	n.PSK = key
	if !wifiStatus(station) {
		t.Fatal("connection lost")
	}
	if _, err := os.Stat(live + "/wifi.conf"); !os.IsNotExist(err) {
		t.Fatal("temporary profile retained")
	}
	root := t.TempDir()
	for _, p := range []string{"etc/systemd/network", "etc/systemd/system/multi-user.target.wants", "usr/lib/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(root, p), 0755); err != nil {
			t.Fatal(err)
		}
	}
	unit := "/usr/lib/systemd/system/wpa_supplicant@.service"
	if _, err := os.Stat(unit); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unit, root+unit); err != nil {
		t.Fatal(err)
	}
	if err := n.write(root); err != nil {
		t.Fatal(err)
	}
	profile := root + "/etc/wpa_supplicant/wpa_supplicant-gnwifi0.conf"
	if info, err := os.Stat(profile); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe profile permissions")
	}
	if strings.Contains(read(profile), phrase) {
		t.Fatal("passphrase stored")
	}
	disconnect(station)
	time.Sleep(time.Second)
	cmd := exec.Command("wpa_supplicant", "-i", station.Name, "-c", profile)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	for range 25 {
		time.Sleep(500 * time.Millisecond)
		out, e := run(2*time.Second, "", "wpa_cli", "-p", "/run/wpa_supplicant", "-i", station.Name, "status")
		if e == nil && strings.Contains(string(out), "wpa_state=COMPLETED") {
			t.Log("WPA2 association and reconnection with saved profile succeeded")
			return
		}
	}
	t.Fatal("saved profile could not reconnect")
}
