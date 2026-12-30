package host

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Manual offline is durable. Never force an unmount, detach a busy
// mount lazily, or automatically re-open the volume at the next boot.
func (m *Machine) detach(ctx context.Context, name string) error {
	if !volumeName.MatchString(name) || name == "local" {
		return errPlan
	}
	vs, e := m.records()
	if e != nil {
		return e
	}
	for _, v := range vs {
		if v.Name != name {
			continue
		}
		disks, _, err := m.removable(ctx, v, "unmount")
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		op, done := context.WithTimeout(context.Background(), 3*time.Minute)
		defer done()
		dir := filepath.Join(m.volumes, name)
		if !generationUnchanged(disks) {
			return errIdentity
		}
		if err = m.registry.Revoke(name); err != nil {
			return err
		}
		v.Mounted = false
		v.Stage = "offline"
		if err = secure.Save(m.recordFile(name), v); err != nil {
			v.Stage = "ready"
			_ = m.attach(op, v)
			return err
		}
		if _, err = m.r.run(op, time.Minute, nil, umount, "-i", dir); err != nil {
			if e = m.attach(op, v); e != nil {
				return fmt.Errorf("卸载未完成，请重新核验挂载：%w", e)
			}
			return errors.New("存储池正忙，请先关闭打开的文件、共享和虚拟机。已恢复原挂载")
		}
		if _, ok := mountInfo(dir); ok || !generationUnchanged(disks) {
			return errIdentity
		}
		if isZFS(v.Level) {
			if err = m.zfsIdle(op, v, disks, true); err != nil {
				return err
			}
			if _, err = m.r.run(op, time.Minute, nil, zpool, "export", poolName(name)); err != nil {
				return fmt.Errorf("已卸载，ZFS 导出未完成：%w", err)
			}
			m.poolStates.Delete(name)
		}
		return nil
	}
	return errPlan
}
