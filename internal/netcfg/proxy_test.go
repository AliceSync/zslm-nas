package netcfg

import "testing"

func TestProxy(t *testing.T) {
	for input, want := range map[string]string{"": "", "http://127.0.0.1:8888": "http://127.0.0.1:8888", "https://HOST.Example:443/": "https://host.example:443", "http://[fd00::2]:3128": "http://[fd00::2]:3128"} {
		p, e := Proxy(input)
		if e != nil || p != want {
			t.Error(input, p, e)
		}
	}
	for _, s := range []string{"ftp://test:1", "http://server", "http://a:70000", "https://:443", "http://localhost:0", "http://127.1:22", "http://169.254.169.254:80", "http://0.0.0.0:9", "http://[::]:80", "http://[ff02::1]:80", "http://a:b@host:443", "http://a:1#", "http://a:2?", "http://bad%A0:8", "http://a:1/x", "http://a:8;\nRoot", "http://bad..host:8", "https://x:80/$HOME"} {
		if _, e := Proxy(s); e == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
