package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/AliceSync/zslm-nas/internal/host"
)

// Publish the fingerprint of the certificate actually loaded by the HTTPS
// listener. Refresh addresses after DHCP renewals and after initialization.
func publishLogin(ctx context.Context, api host.API, fp string, port func() int, changes <-chan struct{}) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	var failed bool
	for {
		v := host.Request{Op: "display", Name: fp, Port: port()}
		if _, e := os.Stat(filepath.Join(state, "policy.json.initialized")); os.IsNotExist(e) {
			v.Action = "setup"
		}
		run, cancel := context.WithTimeout(ctx, 6*time.Second)
		_, err := api.Do(run, v)
		cancel()
		if err != nil && !failed && ctx.Err() == nil {
			log.Printf("更新登录提示失败: %v", err)
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-changes:
		}
	}
}
