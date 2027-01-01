package netcfg

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestServicesIndependentWithAndWithoutGlobal(t *testing.T) {
	p := profile(t, Profile{Proxy: "http://common.example:80", User: "shared", Password: "global-secret", Bypass: []string{"foo.example"}, Routes: map[string]Route{
		APT: {Mode: "direct"}, Mail: {Mode: "custom", Proxy: "https://mail.example:443", User: "service", Password: "mail-secret"},
		Docker: {Mode: "custom", Proxy: "socks5://docker.example:1080"},
	}})
	if p.APTTransport("") != "DIRECT" || p.For(APT).Proxy != "" || p.For(APT).User != "" || p.For(Push).Password != "global-secret" || p.For(Docker).Password != "" || p.For(Mail).Password != "mail-secret" || p.For(Mail).bypass("foo.example") {
		t.Fatal("wrong service or credentials")
	}
	redacted, flags := p.Redacted()
	b, _ := json.Marshal(redacted)
	if strings.Contains(string(b), "secret") || !flags[Mail] || p.Routes[Mail].Password == "" {
		t.Fatal("redaction changed configuration or leaked a password")
	}
	none := profile(t, Profile{Routes: map[string]Route{APT: {Mode: "custom", Proxy: "socks5://x.example:1040"}, Relay: {Mode: "custom", Proxy: "https://y.example:443"}}, CloudProxyDNS: true})
	if none.Proxy != "" || none.EnvironmentProxy() != "" || none.APTTransport("") != APTBrokerURL+"/" || !none.Active() || none.For(Relay).Proxy != "https://y.example:443" {
		t.Fatal("custom route requires global")
	}
	if _, e := none.For(Relay).Normalized(); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []Profile{
		{Routes: map[string]Route{"random": {Mode: "direct"}}},
		{Routes: map[string]Route{APT: {Mode: "custom", Proxy: APTBrokerURL}}},
		{Routes: map[string]Route{APT: {Mode: "direct", Proxy: "http://else.example:80"}}},
		{Routes: map[string]Route{APT: {Mode: "custom", Proxy: "https://us:pass@else.example:443"}}},
		{Routes: map[string]Route{APT: {Mode: "custom", Proxy: "https://else.example:443", User: "name"}}},
		{Required: true, Proxy: "https://a.example:443", Routes: map[string]Route{Docker: {Mode: "direct"}}},
	} {
		if _, e := bad.Normalized(); e == nil {
			t.Fatal("invalid route accepted")
		}
	}
}
func TestDedicatedDNSDoesNotFollowCaller(t *testing.T) {
	p := profile(t, Profile{DNS: "doh", Resolvers: []string{"https://dns.test/dns-query"}, Hosts: map[string][]string{"dns.test": {"192.0.2.1"}, "resolver.test": {"192.0.2.2"}},
		Routes: map[string]Route{DoH: {Mode: "custom", Proxy: "http://resolver.test:3128", User: "dns", Password: "test"}, Docker: {Mode: "custom", Proxy: "http://images.test:3128"}, Push: {Mode: "direct"}}})
	for _, k := range []string{APT, Docker, Push, Relay, Release} {
		client := p.For(k)
		if v := client.For(DoH); v.User != "dns" || v.Proxy != "http://resolver.test:3128" {
			t.Fatal("bootstrap route replaced")
		}
		if client.Password != "" {
			t.Fatal("DNS secret copied to client")
		}
		if _, e := client.Normalized(); e != nil {
			t.Fatal(e)
		}
	}
	delete(p.Hosts, "resolver.test")
	if _, e := p.Normalized(); e == nil {
		t.Fatal("DoH bootstrap loop")
	}
}
func TestProxyFailureHasNoDirectFallback(t *testing.T) {
	var global, custom atomic.Int32
	handler := func(n *atomic.Int32) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { n.Add(1); w.WriteHeader(407) }
	}
	proxy1 := httptest.NewServer(handler(&global))
	defer proxy1.Close()
	proxy2 := httptest.NewServer(handler(&custom))
	defer proxy2.Close()
	dest, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer dest.Close()
	p := profile(t, Profile{Proxy: proxy1.URL, Routes: map[string]Route{Relay: {Mode: "custom", Proxy: proxy2.URL}}})
	if c, e := p.CloudDial(t.Context(), dest.Addr().String()); e == nil {
		c.Close()
		t.Fatal("fallback")
	}
	if global.Load() != 0 || custom.Load() != 1 {
		t.Fatal("incorrect proxy routing")
	}
	p.Routes[Relay] = Route{Mode: "direct"}
	c, e := p.CloudDial(t.Context(), dest.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	if global.Load() != 0 || custom.Load() != 1 {
		t.Fatal("direct override ignored")
	}
}
