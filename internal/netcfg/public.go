package netcfg

import (
	"net/netip"
	"strings"
)

var blocked = []netip.Prefix{}

func init() {
	for _, block := range strings.Fields(`
 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24
 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24
 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 168.63.129.16/32
 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20
 `) {
		blocked = append(blocked, netip.MustParsePrefix(block))
	}
}

var global6 = netip.MustParsePrefix("2000::/3")

func Public(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !global6.Contains(ip) {
		return false
	}
	for _, prefix := range blocked {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
