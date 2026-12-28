package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AliceSync/go-nas/internal/appliance"
	"github.com/AliceSync/go-nas/internal/secure"
)

func urls() string {
	var list []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ip, _, e := net.ParseCIDR(a.String())
		if e != nil || !ip.IsGlobalUnicast() {
			continue
		}
		list = append(list, "https://"+net.JoinHostPort(ip.String(), "9443")+"/")
	}
	slices.Sort(list)
	if len(list) == 0 {
		return "Waiting for a network address..."
	}
	return strings.Join(list, "\n  ")
}

// This unit runs as the web UID. It writes directly to a local console, not
// the journal, a shell command, /etc/issue or a persistent image.
func welcome(ctx context.Context) error {
	uid, _, e := ids("go-nas")
	if e != nil || uid != os.Geteuid() || !appliance.Enabled() {
		return os.ErrPermission
	}
	st, e := os.Stdout.Stat()
	if e != nil || st.Mode()&os.ModeCharDevice == 0 {
		return os.ErrPermission
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var shown string
	var repeat time.Time
	for {
		if _, e := os.Stat(filepath.Join(state, "policy.json.initialized")); e == nil {
			if shown != "" {
				fmt.Print("\033[2J\033[3J\033[HGo NAS setup complete. Press Enter for local login.\n")
			}
			return nil
		}
		if _, e := os.Stat(filepath.Join(state, "policy.json.initialized")); os.IsNotExist(e) {
			_, fp, x := secure.Certificate(filepath.Join(state, "cert.pem"), filepath.Join(state, "key.pem"), false)
			display := urls()
			if x == nil && (display != shown || !repeat.IsZero() && time.Now().After(repeat)) {
				if _, err := fmt.Printf("\033[2J\033[H\n  GO NAS   |   First boot   |   Debian 13\n\n  %s\n\n  Verify the HTTPS certificate SHA-256 before setup\n  %s\n\n  The first completed registration becomes administrator.\n  Finish setup in your browser on a trusted network.\n\n", display, fp); err != nil {
					// A getty can revoke the tty while initializing. Let systemd reopen
					// the device instead of silently losing the first-boot instructions.
					return err
				}
				if display != shown {
					repeat = time.Now().Add(14 * time.Second)
				} else {
					repeat = time.Time{}
				}
				shown = display
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
