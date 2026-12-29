package host

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Only one foreground operation may reserve storage. It can wait for
// a running inspection, but cannot queue behind another user's command.
type storageGate struct {
	mu         sync.Mutex
	reserved   bool
	inspecting chan struct{}
}

var errStorageBusy = errors.New("另一个存储任务正在进行")

func (g *storageGate) enter(ctx context.Context) error {
	g.mu.Lock()
	if g.reserved {
		g.mu.Unlock()
		return errStorageBusy
	}
	g.reserved = true
	done := g.inspecting
	g.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		case <-time.After(15 * time.Second):
			g.leave()
			return errors.New("磁盘巡检仍在进行，请稍后重试")
		}
	}
	if err := ctx.Err(); err != nil {
		g.leave()
		return err
	}
	return nil
}

func (g *storageGate) leave() {
	g.mu.Lock()
	g.reserved = false
	g.mu.Unlock()
}

func (g *storageGate) inspect() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reserved || g.inspecting != nil {
		return false
	}
	g.inspecting = make(chan struct{})
	return true
}

func (g *storageGate) inspected() {
	g.mu.Lock()
	close(g.inspecting)
	g.inspecting = nil
	g.mu.Unlock()
}
