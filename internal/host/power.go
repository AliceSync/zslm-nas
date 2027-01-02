package host

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"
)

func powerReady(arrays []Array, running string) error {
	if strings.TrimSpace(running) != "" {
		return errors.New("请先正常关闭所有运行中或暂停的虚拟机")
	}
	for _, a := range arrays {
		if a.Sync != "idle" || a.Degraded != 0 {
			return errors.New("请先检查阵列状态并等待重建、同步或修复结束")
		}
	}
	return nil
}

func (m *Machine) power(ctx context.Context, req Request) error {
	if m.appliance == nil || req.Action != "reboot" && req.Action != "poweroff" || req.Confirm != strings.ToUpper(req.Action) {
		return os.ErrPermission
	}
	if err := m.storageOps.enter(ctx); err != nil {
		return err
	}
	defer m.storageOps.leave()
	if e := m.storageIdle(ctx); e != nil {
		return e
	}
	// An install can still be committing or rolling back after its HTTP
	// client disconnected and the Web write lock was released.
	if !m.addonMu.TryRLock() {
		return errors.New("请等待附加组件操作完成")
	}
	defer m.addonMu.RUnlock()
	if !m.vmMu.TryRLock() {
		return errors.New("虚拟机操作正在进行")
	}
	defer m.vmMu.RUnlock()
	running, e := m.virsh(ctx, "list", "--name")
	if e != nil {
		return errors.New("无法核对虚拟机状态，请先检查 libvirt")
	}
	if e = powerReady(readArrays(), running); e != nil {
		return e
	}
	return m.appliance.Power(ctx, req.Action)
}

func (m *Machine) storageIdle(ctx context.Context) error {
	if m.db != "" {
		pools, err := m.savedVolumes()
		if err != nil {
			return err
		}
		for _, v := range pools {
			if err := m.fsAllowed(ctx, v, false); err != nil {
				return err
			}
			if isZFS(v.Level) && (v.Stage == "ready" || v.Replacement != nil) && available(zpool) {
				raw, e := m.r.run(ctx, 6*time.Second, nil, zpool, "status", "-LP", poolName(v.Name))
				scan := scanSummary(string(raw))
				if e == nil && (strings.Contains(scan, "in progress") || strings.Contains(scan, "paused") || strings.Contains(string(raw), "(resilvering)")) {
					return errors.New("请先等待 ZFS 校验或重建结束")
				}
			}
		}
	}
	return nil
}
