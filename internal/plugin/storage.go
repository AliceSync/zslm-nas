package plugin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/AliceSync/zslm-nas/internal/host"
	"github.com/AliceSync/zslm-nas/internal/model"
)

var errReportPool = errors.New("个人报告池已离线、受保护或身份发生变化，恢复原池后重试")

// Resolve the policy only for the first scan or positive schedule. Changes
// apply to future plans, never to a reference used by an existing plan.
func (b *Broker) assignStorage(ctx context.Context, g *model.ToolScope) error {
	if !b.fs.ManagedPools() {
		return nil
	}
	if g.Storage == (model.ToolStorage{}) {
		if b.host == nil {
			return errReportPool
		}
		reply, err := b.host.Do(ctx, host.Request{Op: "report-storage"})
		if err != nil {
			return err
		}
		if reply.ToolStorage == nil || !reply.ToolStorage.Valid() {
			return errReportPool
		}
		g.Storage = *reply.ToolStorage
	}
	if !b.available(*g) {
		return errReportPool
	}
	return nil
}

func (b *Broker) available(g model.ToolScope) bool {
	if !b.fs.ManagedPools() {
		return true
	}
	dir, err := b.fs.OpenReports(g.Storage)
	if err != nil {
		return false
	}
	dir.Close()
	return true
}

// Keep the descriptor open across the entire operation, including fsync
// of the parent by secure.Replace. No path from the client is accepted.
func (b *Broker) reportPath(g model.ToolScope) (string, func(), error) {
	if !model.Name(g.User) || !model.Plugin(g.ID) {
		return "", nil, os.ErrPermission
	}
	if !b.fs.ManagedPools() {
		return b.file(g), func() {}, nil
	}
	dir, err := b.fs.OpenReports(g.Storage)
	if err != nil {
		return "", nil, errReportPool
	}
	name := filepath.Join(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()), g.User+"."+g.ID+".json")
	return name, func() { dir.Close() }, nil
}
