package netcfg

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	app "github.com/AliceSync/zslm-nas/gnapp/v2"
)

func TestAppNetworkTargetsAndRoutes(t *testing.T) {
	n := AppNetwork{Mode: "list", Route: Route{Mode: "inherit"}, Rules: []Destination{{"https", "updates.example.org", 443}, {"tcp", "192.168.22.0/24", 1883}, {"http", "2001:4860::/32", 8080}}}
	if e := n.Check(); e != nil {
		t.Fatal(e)
	}
	for d, ok := range map[Destination]bool{
		{"https", "updates.example.org", 443}: true, {"http", "updates.example.org", 443}: false,
		{"https", "mirror.updates.example.org", 443}: false, {"https", "updates.example.org", 8443}: false,
		{"tcp", "192.168.22.20", 1883}: true, {"tcp", "192.168.23.2", 1883}: false, {"tcp", "allowed.example.org", 1883}: false,
		{"http", "2001:4860::1", 8080}: true, {"http", "2001:4861::1", 8080}: false,
	} {
		if n.Permits(d.Protocol, d.Target, d.Port) != ok {
			t.Error(d)
		}
	}
	for _, d := range []Destination{{"tcp", "localhost", 1}, {"https", "127.0.0.1", 443}, {"https", "169.254.169.254", 443}, {"https", "10.0.0.0/7", 80}, {"http", "example.org/path", 80}, {"tcp", "::ffff:10.0.0.1", 20}, {"https", "0.0.0.0/0", 443}, {"https", "*.example.com", 443}} {
		x := n
		x.Rules = []Destination{d}
		if x.Check() == nil {
			t.Errorf("accepted %+v", d)
		}
	}
	public := AppNetwork{Mode: "public", Route: Route{Mode: "inherit"}}
	if public.Permits("https", "10.0.0.1", 443) || public.Permits("tcp", "1.1.1.1", 443) || public.Permits("http", "service.example.org", 8080) || !public.Permits("https", "service.example.org", 443) {
		t.Fatal("public scope")
	}
	p := Profile{Proxy: "https://example.org:443", User: "global", Password: "global-password", DNS: "doh", Routes: map[string]Route{DoH: {Mode: "custom", Proxy: "https://1.1.1.1:443", User: "dns", Password: "dns-password"}}}
	n.Route = Route{Mode: "custom", Proxy: "socks5://proxy.example.org:1080", User: "task", Password: "component-password"}
	if n.Check() == nil {
		t.Fatal("component credentials tied to unverified name")
	}
	n.Route.Proxy = "https://proxy.example.org:1080"
	v, e := n.Profile(p)
	if e != nil || v.User != "task" || v.Routes[DoH].User != "dns" || n.Redacted().Route.Password != "" || p.User != "global" {
		t.Fatal("cross-route credentials", e)
	}
	n.Route = Route{Mode: "direct"}
	p.Required = true
	if _, e = n.Profile(p); e == nil {
		t.Fatal("direct under forced proxy")
	}
}
func TestAppPinnedAddressAndHTTPBroker(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "93.184.216.34:80" || r.Header.Get("Proxy-Authorization") != "Basic dTpw" {
			t.Error("unexpected proxy request")
			w.WriteHeader(403)
			return
		}
		calls.Add(1)
		c, b, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		req, e := http.ReadRequest(b.Reader)
		if e != nil {
			return
		}
		if req.Host != "service.example.org" || req.Header.Get("Proxy-Authorization") != "" {
			t.Error("forwarded proxy credentials")
		}
		io.WriteString(c, "HTTP/1.1 301 Redirect\r\nContent-Length: 3\r\nLocation: http://local.invalid/\r\nConnection: close\r\n\r\none")
	}))
	defer upstream.Close()
	n := AppNetwork{Mode: "list", Route: Route{Mode: "custom", Proxy: upstream.URL, User: "u", Password: "p"}, Rules: []Destination{{"http", "service.example.org", 80}}}
	p := Profile{Hosts: map[string][]string{"service.example.org": {"93.184.216.34"}}}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	if _, err := n.DialAppPinned(ctx, p, "http", "service.example.org", 80, netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("pin not in DNS")
	}
	m := app.Manifest{Permissions: []app.Permission{{Name: "http"}}}
	cmd := app.Network{Method: "GET", URL: "http://service.example.org/"}
	res, err := n.Exchange(ctx, p, m, cmd)
	if err != nil || res.Status != 301 || string(res.Content) != "one" {
		t.Fatal(res, err)
	}
	p.Hosts["service.example.org"] = append(p.Hosts["service.example.org"], "192.168.1.3")
	if _, err = n.Exchange(ctx, p, m, cmd); err == nil {
		t.Fatal("accepted mixed DNS")
	}
	if calls.Load() != 1 {
		t.Fatal("unapproved connections")
	}
}
