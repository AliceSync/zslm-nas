package transfer

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/AliceSync/zslm-nas/internal/netcfg"
)

var errProxy = errors.New("无法建立代理隧道，请检查代理地址、证书和 CONNECT 权限")

func tunnel(raw string) (dialFunc, error) {
	clean, e := netcfg.Proxy(raw)
	if e != nil || clean == "" {
		return nil, netcfg.ErrProxy
	}
	return policyDial(netcfg.Profile{Proxy: clean}, clean), nil
}
func policyDial(profile netcfg.Profile, proxy string) dialFunc {
	return func(ctx context.Context, _ string, remote string) (net.Conn, error) {
		// DNS and its upstream auth always use the original system profile.
		// Never send system credentials to a dedicated download proxy.
		c, e := profile.DialVerified(ctx, remote, proxy)
		if e != nil && proxy != "" {
			return nil, errProxy
		}
		return c, e
	}
}
func managedClient(profile netcfg.Profile, proxy string) (*http.Client, error) {
	p, err := profile.Normalized()
	if err != nil {
		return nil, err
	}
	target, err := netcfg.Proxy(proxy)
	if err != nil {
		return nil, err
	}
	if p.Required && target == "" {
		return nil, netcfg.ErrPolicy
	}
	c := client()
	c.Transport.(*http.Transport).DialContext = checkedDial(p.Lookup, policyDial(p, target))
	return c, nil
}
