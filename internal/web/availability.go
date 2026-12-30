package web

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AliceSync/zslm-nas/internal/plugin"
	"github.com/AliceSync/zslm-nas/internal/transfer"
)

// Keep failure details in the local journal only. Alerts are a fixed, bounded
// set of component names, never the contents of files or external responses.
type availability struct {
	workersDown atomic.Bool
	fetchDown   atomic.Bool
	mu          sync.Mutex
	alerts      []alert
}

var errToolsOffline = errors.New("存储扫描工具暂不可用，请检查服务身份、通信和报告目录")

func (s *Server) warn(title, detail, app string, e error) {
	s.offline.mu.Lock()
	defer s.offline.mu.Unlock()
	for _, v := range s.offline.alerts {
		if v.Title == title {
			return
		}
	}
	s.offline.alerts = append(s.offline.alerts, alert{"orange", title, detail, app})
	log.Printf("%s: %v", title, e)
}

func (s *Server) componentAlerts() []alert {
	s.offline.mu.Lock()
	defer s.offline.mu.Unlock()
	return append([]alert(nil), s.offline.alerts...)
}

func (s *Server) WorkerFailure(e error) {
	s.offline.workersDown.Store(true)
	s.warn("存储扫描工具已暂停", "请核对独立进程账户、通信套接字和报告目录，修复后重启网页服务。", "plugins", e)
}

func (s *Server) pluginStatus() []plugin.Status {
	if s.offline.workersDown.Load() || s.plugins == nil {
		return nil
	}
	return s.plugins.Status()
}

func (s *Server) watchFetch(ctx context.Context, uid int) {
	// Let the independently started service bind before reporting an outage.
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.offline.fetchDown.Store(!transfer.Ready(ctx, uid))
			timer.Reset(30 * time.Second)
		}
	}
}
