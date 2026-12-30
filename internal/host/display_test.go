package host

import (
	"github.com/AliceSync/zslm-nas/internal/secure"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginIssue(t *testing.T) {
	var addrs []net.Addr
	for _, s := range []string{"127.0.0.1/8", "fe80::1/64", "10.0.0.1/8", "fd00::1/64", "10.0.0.1/8"} {
		ip, n, _ := net.ParseCIDR(s)
		n.IP = ip
		addrs = append(addrs, n)
	}
	fp := strings.Repeat("1A", 32)
	b, err := issueText(443, fp, true, addrs)
	if err != nil || !strings.Contains(b, fp) || !strings.Contains(b, "https://[fd00::1]/") || strings.Contains(b, "127.") || strings.Contains(b, "fe80") || strings.Count(b, "https://10.0.0.1/") != 1 || !strings.Contains(b, "administrator") || strings.ContainsAny(b, "\\\033") {
		t.Fatal(err, b)
	}
	b, err = issueText(10443, fp, false, addrs)
	if err != nil || !strings.Contains(b, "https://[fd00::1]:10443/") || strings.Contains(b, "administrator") || !strings.Contains(b, "zslm.org") {
		t.Fatal(err, b)
	}
	for _, bad := range []string{"", fp + "\n", fp[2:] + "\\n", strings.Repeat("g", 64)} {
		if _, e := issueText(443, bad, false, nil); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestConsoleDuringOutageAndLateNetwork(t *testing.T) {
	dir := t.TempDir()
	last, live, issue := filepath.Join(dir, "console.json"), filepath.Join(dir, "live.json"), filepath.Join(dir, "out", "banner.issue")
	if text := consoleText(dir, live, nil); !strings.Contains(text, "ZSLM NAS") || !strings.Contains(text, "Waiting") || !strings.Contains(text, "SHA-256") {
		t.Fatal(text)
	}
	ip, n, _ := net.ParseCIDR("192.0.2.9/24")
	n.IP = ip
	addrs := []net.Addr{n}
	fp := strings.Repeat("CA", 32)
	if err := secure.Save(last, ConsoleInfo{Port: 9443, Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	if err := secure.Save(live, ConsoleInfo{Port: 443, Fingerprint: "\\n\\u\nFAKE"}); err != nil {
		t.Fatal(err)
	}
	text := consoleText(dir, live, addrs)
	if !strings.Contains(text, fp) || !strings.Contains(text, "https://192.0.2.9:9443/") || !strings.Contains(text, "Last known") || strings.Contains(text, "FAKE") {
		t.Fatal(text)
	}
	if err := secure.Save(live, ConsoleInfo{Port: 443, Fingerprint: fp, Setup: true}); err != nil {
		t.Fatal(err)
	}
	text = consoleText(dir, live, addrs)
	if !strings.Contains(text, "https://192.0.2.9/") || !strings.Contains(text, "First setup") {
		t.Fatal(text)
	}
	for _, want := range []bool{true, false} {
		if change, err := saveIssue(issue, text); err != nil || change != want {
			t.Fatal(change, err)
		}
	}
	if st, err := os.Stat(issue); err != nil || st.Mode().Perm() != 0644 {
		t.Fatal("getty cannot read the banner")
	}
}

func TestConsoleLabelCannotChangePrompt(t *testing.T) {
	v := ConsoleInfo{Name: "海岸 NAS-04", Port: 443, Fingerprint: strings.Repeat("FA", 32)}
	if !strings.Contains(renderConsole(v, true, nil), v.Name) {
		t.Fatal("missing device label")
	}
	for _, bad := range []string{"foo\\n", "bad\rname", "bad\nname", "bad\u202e", "bad\x1b[31m", "bad%a"} {
		v.Name = bad
		got := renderConsole(v, true, nil)
		if strings.Contains(got, "Device:") || strings.Contains(got, bad) || !strings.Contains(got, v.Fingerprint) {
			t.Fatal("untrusted label changed prompt")
		}
	}
}
