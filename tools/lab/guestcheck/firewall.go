package main

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
)

// Also forward 127.0.0.1:26680 to this guest's TCP 17080. This dedicated
// test machine starts without a firewall policy and uses the default ports.
func (g *guest) firewall(mode string) error {
	var s host.FirewallStatus
	read := func(action string, policy *host.FirewallPolicy) error {
		var r struct{ Firewall *host.FirewallStatus }
		var e error
		g.client.CloseIdleConnections()
		if action == "" {
			e = g.call("host?op=firewall", nil, &r)
		} else {
			token := s.Token
			if action != "save" && s.Trial != nil {
				token = s.Trial.ID
			}
			e = g.call("host", map[string]any{"request": map[string]any{"op": "firewall", "action": action, "token": token, "firewall": policy}}, &r)
		}
		if e != nil {
			return e
		}
		if r.Firewall == nil || !r.Firewall.Available || r.Firewall.Warning != "" || !slices.Contains(r.Firewall.Protected, 443) || !slices.Contains(r.Firewall.Protected, 22) {
			return fmt.Errorf("firewall %q not ready", action)
		}
		s = *r.Firewall
		return nil
	}
	if e := read("", nil); e != nil {
		return e
	}
	if mode == "firewall-verify" {
		if !s.Active || !s.Output || s.OutputDefault != "drop" || s.Trial != nil || !slices.Contains(s.Protected, 80) || len(s.Rules) != 2 {
			return errors.New("policy did not survive reboot or unconfirmed changes persisted")
		}
		if e := read("save", &host.FirewallPolicy{Default: "drop"}); e != nil {
			return e
		}
		if e := read("keep", nil); e != nil {
			return e
		}
		if s.Active || s.Trial != nil {
			return errors.New("firewall not restored to off")
		}
		fmt.Println("verified confirmed rules on reboot and unconfirmed trial rollback")
		return nil
	}
	if s.Enabled || s.Trial != nil || s.Active || len(s.Rules) != 0 || len(s.Groups) != 0 || !slices.Contains(s.Protected, 80) {
		return errors.New("requires a fresh guest with a disabled default firewall")
	}
	trial := host.FirewallPolicy{Enabled: true, Default: "drop", Output: true, OutputDefault: "drop",
		Groups: []host.AddressGroup{{Name: "lan", Addresses: []string{"10.0.2.0/24"}}},
		Rules: []host.FirewallRule{
			{Direction: "input", Protocol: "tcp", Source: "@lan", Port: 41231, End: 41234, Action: "accept", Log: true},
			{Direction: "output", Protocol: "tcp", Destination: "2001:db8::/32", Port: 443, Action: "drop", Log: true},
		}}
	if e := read("save", &trial); e != nil {
		return e
	}
	if !s.Active || s.Trial == nil || !s.Output {
		return errors.New("missing candidate")
	}
	if e := read("", nil); e != nil {
		return e
	}
	if mode == "firewall-reboot" {
		if e := read("keep", nil); e != nil {
			return e
		}
		if !s.Active || s.Trial != nil {
			return errors.New("policy not committed")
		}
		if e := read("save", &host.FirewallPolicy{Default: "drop"}); e != nil {
			return e
		}
		if s.Active || s.Trial == nil {
			return errors.New("unexpected disabled trial state")
		}
		fmt.Println("reboot the lab guest now to verify recovery of the previous policy")
		return nil
	}
	setHTTP := func(port int) error {
		var result struct {
			TrialID        string
			Port, HTTPPort int
		}
		if e := g.call("entrance", map[string]any{"action": "try", "port": 443, "httpPort": port}, &result); e != nil {
			return e
		}
		if result.TrialID == "" {
			return errors.New("missing port trial")
		}
		if e := read("", nil); e != nil {
			return e
		}
		if !slices.Contains(s.Protected, 80) || !slices.Contains(s.Protected, 17080) {
			return errors.New("new and old ports not both protected")
		}
		result2 := struct{ Port, HTTPPort int }{}
		if e := g.call("entrance", map[string]any{"action": "confirm", "trialId": result.TrialID}, &result2); e != nil {
			return e
		}
		if result2.Port != 443 || result2.HTTPPort != port {
			return errors.New("redirect port not applied")
		}
		if e := read("", nil); e != nil {
			return e
		}
		oldPort := 80
		if port == 80 {
			oldPort = 17080
		}
		if !slices.Contains(s.Protected, port) || slices.Contains(s.Protected, oldPort) {
			return errors.New("stale protected port")
		}
		return nil
	}
	if e := setHTTP(17080); e != nil {
		return e
	}
	c := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest("GET", "http://127.0.0.1:26680/", nil)
	if err != nil {
		return err
	}
	req.Host = "10.0.2.15:17080"
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode < 300 || res.StatusCode >= 400 || !strings.HasPrefix(res.Header.Get("Location"), "https://10.0.2.15/") {
		return fmt.Errorf("no secure redirect (%d)", res.StatusCode)
	}
	if e := setHTTP(80); e != nil {
		return e
	}
	if s.Trial == nil {
		return errors.New("lost firewall trial")
	}
	fmt.Println("verified new HTTPS connections and HTTP redirects under dual default drop, waiting for timer")
	time.Sleep(125 * time.Second)
	if e := read("", nil); e != nil {
		return e
	}
	if s.Active || s.Trial != nil || s.Enabled {
		return errors.New("automatic rollback did not run")
	}
	fmt.Println("verified kernel trial timeout and automatic recovery")
	return nil
}
