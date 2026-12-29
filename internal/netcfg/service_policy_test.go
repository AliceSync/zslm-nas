package netcfg

import "testing"

func TestNotificationDestinations(t *testing.T) {
	p := Profile{Hosts: map[string][]string{"smtp.example.org": {"192.168.2.2", "1.1.1.1"}}}
	if _, err := p.DialService(t.Context(), "smtp.example.org:465", false); err != ErrPolicy {
		t.Fatal("mixed private answer")
	}
	for _, dst := range []string{"127.0.0.1:443", "[::1]:587", "169.254.169.254:80", "0.0.0.0:443", "[::ffff:127.0.0.1]:443"} {
		if _, e := p.DialService(t.Context(), dst, true); e != ErrPolicy {
			t.Fatal(dst, e)
		}
	}
	if _, e := (Profile{Required: true}).DialService(t.Context(), "1.1.1.1:443", false); e != ErrPolicy {
		t.Fatal("proxy bypass")
	}
}
