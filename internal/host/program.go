package host

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

func (m *Machine) PrepareProgram(ctx context.Context, owner, contentType string, r io.Reader) (appliance.ProgramPreview, error) {
	if m.appliance == nil || !secure.Hex(owner, 32) {
		return appliance.ProgramPreview{}, os.ErrPermission
	}
	return m.appliance.PrepareProgram(ctx, owner, contentType, r)
}

func (m *Machine) program(ctx context.Context, r Request) (Reply, error) {
	if m.appliance == nil || !secure.Hex(r.Owner, 32) {
		return Reply{}, os.ErrPermission
	}
	if r.Action == "install" {
		if e := m.storageOps.enter(ctx); e != nil {
			return Reply{}, e
		}
		defer m.storageOps.leave()
		if !m.appDataMu.TryLock() {
			return Reply{}, errors.New("请等待应用操作结束")
		}
		defer m.appDataMu.Unlock()
		if !m.addonMu.TryLock() {
			return Reply{}, errors.New("请等待附加组件操作结束")
		}
		defer m.addonMu.Unlock()
		if !m.vmMu.TryLock() {
			return Reply{}, errors.New("请等待虚拟机操作结束")
		}
		defer m.vmMu.Unlock()
		if m.docker.Pulling() {
			return Reply{}, errors.New("请等待镜像拉取结束")
		}
		if e := powerReady(readArrays(), ""); e != nil {
			return Reply{}, e
		}
		if e := m.storageIdle(ctx); e != nil {
			return Reply{}, e
		}
	}
	st, e := m.appliance.Program(ctx, r.Action, r.Owner, r.Token)
	return Reply{Program: &st}, e
}

func (c *Client) PrepareProgram(ctx context.Context, owner, contentType string, r io.Reader) (appliance.ProgramPreview, error) {
	req, e := http.NewRequestWithContext(ctx, "POST", "http://local/program/preview", io.LimitReader(r, appliance.MaxProgramUpload+1))
	if e != nil {
		return appliance.ProgramPreview{}, e
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Program-Owner", owner)
	result, e := c.submit(req)
	if e != nil {
		return appliance.ProgramPreview{}, e
	}
	if result.ProgramPreview == nil {
		return appliance.ProgramPreview{}, ErrUnavailable
	}
	return *result.ProgramPreview, nil
}
