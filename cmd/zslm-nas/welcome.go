package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Record only public facts, never a credential or the private key. The
// runtime record lives exactly as long as the Web systemd unit. The last
// known record survives a restart even if the next Web launch fails.
func publishLogin(ctx context.Context, tls *secure.WebTLS, port func() int, name func() string, changes <-chan struct{}, agent host.API) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	var saved, live host.ConsoleInfo
	path := filepath.Join(state, "console.json")
	if err := secure.Load(path, &saved); err != nil {
		saved = host.ConsoleInfo{}
	}
	var failed, syncFailed bool
	var announced int
	for {
		_, err := os.Stat(filepath.Join(state, "policy.json.initialized"))
		next := host.ConsoleInfo{Name: name(), Port: port(), Fingerprint: tls.Status().Fingerprint, Setup: os.IsNotExist(err)}
		var issue error
		if live != next {
			if err := secure.Save(host.LiveConsole, next); err == nil {
				live = next
			} else {
				issue = err
			}
		}
		if saved != next {
			if err := secure.Save(path, next); err == nil {
				saved = next
			} else {
				issue = err
			}
		}
		if issue != nil && !failed {
			log.Printf("更新登录提示失败: %v", issue)
		}
		failed = issue != nil
		// Announce after publishing the banner. A slow or unavailable
		// system agent must never hold up serving HTTPS or the first prompt.
		if agent != nil && live == next && next.Port != announced {
			call, cancel := context.WithTimeout(ctx, 15*time.Second)
			_, err := agent.Do(call, host.Request{Op: "firewall", Action: "listener", Listener: next.Port})
			cancel()
			if err == nil {
				announced = next.Port
			} else if !syncFailed && ctx.Err() == nil {
				log.Printf("同步防火墙管理端口失败，将重试: %v", err)
			}
			syncFailed = err != nil
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-changes:
		case <-tls.Changed():
		}
	}
}
