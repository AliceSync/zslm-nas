package host

import (
	"net"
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
