package host

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// This is part of the normal getty prompt. Do not write directly to a TTY,
// interrupt a logged-in session, or interpolate any getty escape sequences.
const mark = `
   #######   ######  ##       ##     ##
       ##   ##       ##       ###   ###
      ##     #####   ##       ## # # ##
     ##          ##  ##       ##  #  ##
   #######  ######   #######  ##     ##

   ZSLM NAS   /   zslm.org   /   Debian 13
`

func issueText(port int, fp string, setup bool, addrs []net.Addr) (string, error) {
	if port < 1 || port > 65535 || !secure.Hex(strings.ToLower(fp), 32) || len(fp) != 64 {
		return "", os.ErrInvalid
	}
	var addresses []string
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr().Unmap()
		if !ip.IsGlobalUnicast() {
			continue
		}
		h := ip.String()
		if port != 443 {
			h = net.JoinHostPort(h, strconv.Itoa(port))
		} else if ip.Is6() {
			h = "[" + h + "]"
		}
		addresses = append(addresses, "https://"+h+"/")
	}
	slices.Sort(addresses)
	addresses = slices.Compact(addresses)
	var b strings.Builder
	b.WriteString(mark)
	if len(addresses) == 0 {
		b.WriteString("\n   Waiting for a network address...\n")
	} else {
		b.WriteString("\n   Web console\n")
		for _, addr := range addresses[:min(5, len(addresses))] {
			fmt.Fprintf(&b, "   %s\n", addr)
		}
	}
	fmt.Fprintf(&b, "\n   HTTPS certificate SHA-256\n   %s\n", strings.ToUpper(fp))
	if setup {
		b.WriteString("\n   First setup: create the administrator on a trusted network now.\n")
	}
	b.WriteString("\n")
	return b.String(), nil
}

func updateIssue(ctx context.Context, r runner, dir string, port int, fp string, setup bool) error {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	b, err := issueText(port, fp, setup, addrs)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "50-zslm-nas.issue")
	if old, err := os.ReadFile(path); err == nil && string(old) == b {
		return nil
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := secure.Replace(path, []byte(b)); err != nil {
		return err
	}
	if err := os.Chmod(path, 0644); err != nil {
		return err
	}
	// agetty --reload refreshes idle prompts, leaving typed input intact.
	if _, err := r.run(ctx, 4*time.Second, nil, "/usr/sbin/agetty", "--reload"); err != nil {
		_ = os.Remove(path) // retry on the next tick
		return err
	}
	return nil
}
