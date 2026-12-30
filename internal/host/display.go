package host

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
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
	return renderConsole(ConsoleInfo{Port: port, Fingerprint: fp, Setup: setup}, true, addrs), nil
}

const LiveConsole = "/run/zslm-nas-plugins/console.json"

type ConsoleInfo struct {
	Name        string `json:"name,omitempty"`
	Port        int    `json:"port"`
	Fingerprint string `json:"fingerprint"`
	Setup       bool   `json:"setup"`
}

func (i ConsoleInfo) valid() bool {
	return i.Port > 0 && i.Port <= 65535 && secure.Hex(strings.ToLower(i.Fingerprint), 32)
}

func renderConsole(info ConsoleInfo, live bool, addrs []net.Addr) string {
	port, fp, setup := info.Port, info.Fingerprint, info.Setup
	if !info.valid() {
		port = 443
		fp = "Not yet available - check the Web service"
		setup = false
		live = false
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
	// The reader runs with more privileges than the publisher. Validate
	// independently so an invalid label cannot alter the surrounding prompt.
	if info.valid() && !setup && model.ValidSystemName(info.Name) {
		fmt.Fprintf(&b, "   Device: %s\n", info.Name)
	}
	if len(addresses) == 0 {
		b.WriteString("\n   Waiting for a network address...\n")
		fmt.Fprintf(&b, "   HTTPS port %d    |    Check the network cable or DHCP.\n", port)
	} else {
		b.WriteString("\n   Web console\n")
		for _, addr := range addresses[:min(5, len(addresses))] {
			fmt.Fprintf(&b, "   %s\n", addr)
		}
	}
	fmt.Fprintf(&b, "\n   HTTPS certificate SHA-256\n   %s\n", strings.ToUpper(fp))
	if !live {
		b.WriteString("   Last known settings. Web may be starting or unavailable.\n")
		b.WriteString("   Check: systemctl status zslm-nas\n")
	} else if setup {
		b.WriteString("\n   First setup: create the administrator on a trusted network now.\n")
	}
	b.WriteString("   SSH and console login: use your Web admin username.\n\n")
	return b.String()
}

// The display helper has no IPC dependency on storage, the Web server,
// IP assignment or time sync. Ignore malformed records rather than printing
// untrusted content in the terminal (including getty backslash escapes).
func readConsole(path string) (ConsoleInfo, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ConsoleInfo{}, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1024 {
		return ConsoleInfo{}, false
	}
	var v ConsoleInfo
	if err := secure.Decode(io.LimitReader(f, 1025), &v); err != nil || !v.valid() {
		return ConsoleInfo{}, false
	}
	return v, true
}
func consoleText(state, live string, addrs []net.Addr) string {
	info, ok := readConsole(live)
	if !ok {
		info, _ = readConsole(filepath.Join(state, "console.json"))
	}
	return renderConsole(info, ok, addrs)
}

func saveIssue(path, body string) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && string(old) == body {
		st, e := os.Lstat(path)
		if e == nil && st.Mode().IsRegular() && st.Mode().Perm() == 0644 {
			return false, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return false, err
	}
	if err := secure.Replace(path, []byte(body)); err != nil {
		return false, err
	}
	return true, os.Chmod(path, 0644)
}

func Display(ctx context.Context, state string, once bool) error {
	const path = "/run/issue.d/50-zslm-nas.issue"
	timer := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	pending := false
	warned := false
	for {
		addrs, _ := net.InterfaceAddrs()
		body := consoleText(state, LiveConsole, addrs)
		changed, err := saveIssue(path, body)
		if err == nil && (changed || pending) {
			_, err = (commands{}).run(ctx, 3*time.Second, nil, "/usr/sbin/agetty", "--reload")
			pending = err != nil // keep a valid issue even if the reload itself fails
		}
		if err != nil && !warned {
			log.Printf("无法刷新终端登录提示: %v", err)
		}
		warned = err != nil
		if once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
	}
}
