package host

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/AliceSync/zslm-nas/internal/appliance"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sharing"
)

const (
	smbpasswd = "/usr/bin/smbpasswd"
	serverSMB = "/usr/sbin/smbd"
	serverFTP = "/usr/sbin/vsftpd"
	serverNFS = "/usr/sbin/rpc.nfsd"
)

func exportInstalled(p string) bool {
	switch p {
	case "smb":
		return available(smbpasswd) && available(serverSMB)
	case "nfs":
		return available(serverNFS) && available("/usr/sbin/rpc.mountd") && available("/usr/sbin/exportfs")
	case "ftp":
		return available(serverFTP) && available("/usr/bin/openssl")
	}
	return false
}
func exportUnit(p string) string { return "zslm-nas-" + p + ".service" }

func (m *Machine) exportState(ctx context.Context, p string) (ExportStatus, error) {
	status := ExportStatus{Installed: exportInstalled(p)}
	state, e := m.r.run(ctx, 5*time.Second, nil, systemctl, "show", "--value", "--property=ActiveState", exportUnit(p))
	if e != nil {
		return status, errors.New("无法核对共享服务状态")
	}
	switch strings.TrimSpace(string(state)) {
	case "active":
		status.Running = true
	case "failed":
		status.Warning = "启动失败，请查看日志中心的共享服务日志"
	case "inactive":
	default:
		status.Warning = "服务正在切换状态，请稍后刷新"
	}
	if p == "ftp" && status.Running {
		if pin, e := os.ReadFile(filepath.Join(sharing.Runtime, "ftp", "fingerprint")); e == nil && len(pin) <= 100 {
			status.Fingerprint = strings.TrimSpace(string(pin))
		}
	}
	return status, nil
}

func (m *Machine) controlExports(ctx context.Context, r Request) (Reply, error) {
	p := r.Name
	if m.appliance == nil || !appliance.Enabled() || !model.NativeShare(p) {
		return Reply{}, os.ErrPermission
	}
	if r.Action == "status" {
		st, e := m.exportState(ctx, p)
		return Reply{Export: &st}, e
	}
	if r.Action == "password" && (p == "smb" || p == "ftp") {
		if !m.exportsMu.TryLock() {
			return Reply{}, errors.New("请等待其他共享操作完成")
		}
		defer m.exportsMu.Unlock()
		if p == "ftp" {
			if !secure.Hex(r.Token, 18) {
				return Reply{}, os.ErrPermission
			}
			secret, err := m.r.run(ctx, 8*time.Second, strings.NewReader(r.Token+"\n"), "/usr/bin/openssl", "passwd", "-6", "-stdin")
			defer clear(secret)
			value := strings.TrimSpace(string(secret))
			if err != nil || !model.ValidFTPVerifier(value) {
				return Reply{}, errors.New("无法生成 FTPS 凭据，请检查 openssl 组件")
			}
			return Reply{Text: value}, nil
		}
		digest, e := m.sambaCredential(ctx, r.Token)
		return Reply{Text: digest}, e
	}
	if r.Action != "apply" && r.Action != "stop" {
		return Reply{}, os.ErrPermission
	}
	if e := m.storageOps.enter(ctx); e != nil {
		return Reply{}, e
	}
	defer m.storageOps.leave()
	m.exportsMu.Lock()
	defer m.exportsMu.Unlock()
	if r.Action == "apply" {
		if e := sharing.Validate(p, r.Exports); e != nil {
			return Reply{}, e
		}
		if e := sharing.Network(r.Exports); e != nil {
			return Reply{}, e
		}
		if !exportInstalled(p) {
			return Reply{}, errors.New("缺少协议组件，请在系统设置内安装对应 Debian 软件包")
		}
	}
	if e := m.stopExports(ctx, p); e != nil {
		return Reply{}, e
	}
	if r.Action == "stop" {
		return Reply{Export: &ExportStatus{Installed: exportInstalled(p)}}, nil
	}
	st, e := m.startExports(ctx, p, r.Exports)
	if e != nil {
		return Reply{}, errors.Join(e, m.stopExports(context.WithoutCancel(ctx), p))
	}
	return Reply{Export: &st}, nil
}

func (m *Machine) stopExports(ctx context.Context, p string) error {
	// A completed systemd stop terminates all sessions before releasing binds.
	if _, e := m.r.run(ctx, 28*time.Second, nil, systemctl, "stop", exportUnit(p)); e != nil {
		return fmt.Errorf("无法停止 %s，请核对服务日志：%w", p, e)
	}
	st, e := m.exportState(ctx, p)
	if e != nil || st.Running {
		return errors.New("未能确认共享服务已停止，目录仍受保护")
	}
	if p == "nfs" && !serverStopped() {
		return errors.New("仍有 NFS 线程运行，未更改现有导出")
	}
	return clearExportRoot(p)
}
func serverStopped() bool {
	b, e := os.ReadFile("/proc/fs/nfsd/threads")
	return os.IsNotExist(e) || e == nil && strings.TrimSpace(string(b)) == "0"
}

func (m *Machine) startExports(ctx context.Context, p string, list []model.Share) (ExportStatus, error) {
	if e := m.prepareExportRoot(p, list); e != nil {
		return ExportStatus{}, e
	}
	if _, e := m.r.run(ctx, 32*time.Second, nil, systemctl, "start", exportUnit(p)); e != nil {
		return ExportStatus{}, fmt.Errorf("无法启动 %s，请在日志中心查看共享服务日志：%w", p, e)
	}
	// Type=exec reports a successful exec before a daemon can bind a port.
	// Read the kernel listeners and require this daemon to stay active.
	for attempt := 0; attempt < 30; attempt++ {
		select {
		case <-ctx.Done():
			return ExportStatus{}, ctx.Err()
		case <-time.After(120 * time.Millisecond):
		}
		if attempt > 1 && exportListening(p, list[0].Host) {
			st, e := m.exportState(ctx, p)
			if e == nil && st.Running {
				return st, nil
			}
		}
	}
	return ExportStatus{}, errors.New("未能确认所选地址的监听状态，请检查端口冲突和服务日志")
}

// Use Samba's own password tool with a disposable, private passdb. Neither
// the plaintext nor a reusable verifier is passed to argv or journald.
func (m *Machine) sambaCredential(ctx context.Context, key string) (string, error) {
	if !secure.Hex(key, 18) {
		return "", os.ErrPermission
	}
	if !exportInstalled("smb") {
		return "", errors.New("请先安装 Samba 组件")
	}
	dir, e := os.MkdirTemp(m.db, ".samba-secret-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "smb.conf")
	db := filepath.Join(dir, "passwords")
	conf := "[global]\nserver role = standalone server\npassdb backend = smbpasswd:" + db + "\n"
	for _, field := range []string{"private dir", "lock directory", "state directory", "cache directory", "pid directory"} {
		conf += field + " = " + dir + "\n"
	}
	if e = os.WriteFile(file, []byte(conf), 0600); e != nil {
		return "", e
	}
	if _, e = m.r.run(ctx, 12*time.Second, strings.NewReader(key+"\n"+key+"\n"), smbpasswd, "-s", "-c", file, "-a", "zslm-nas"); e != nil {
		return "", errors.New("Samba 未能创建独立共享凭据，请检查 samba-common-bin")
	}
	body, e := os.ReadFile(db)
	if e != nil {
		return "", errors.New("无法读取临时 Samba 凭据")
	}
	defer clear(body)
	for _, line := range strings.Split(string(body), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) > 4 && parts[0] == "zslm-nas" {
			digest := strings.ToLower(parts[3])
			if secure.Hex(digest, 16) {
				return digest, nil
			}
		}
	}
	return "", errors.New("Samba 返回了未知的凭据格式")
}

func (m *Machine) withdrawExports(ctx context.Context, volume string) {
	m.exportsMu.Lock()
	defer m.exportsMu.Unlock()
	for _, p := range []string{"smb", "ftp", "nfs"} {
		if !usesPool(filepath.Join(sharing.Runtime, p), volume) {
			continue
		}
		if err := m.stopExports(ctx, p); err != nil {
			log.Printf("撤销共享 %s 失败: %v", p, err)
		}
	}
}

// Include the actual bind mounts in the agent's safety checks. A daemon
// may be down after a crash while its read-only binds still hold the pool.
func usesPool(base, volume string) bool {
	info, e := os.Lstat(base)
	if os.IsNotExist(e) {
		return false
	}
	if e != nil || info.Mode() != os.ModeDir|0700 {
		return true
	}
	var volumes []string
	if e := secure.LoadBounded(filepath.Join(base, "volumes.json"), &volumes, 4096); e != nil || len(volumes) == 0 || len(volumes) > 16 {
		return true
	}
	for _, name := range volumes {
		if name == volume || name != "local" && !volumeName.MatchString(name) {
			return true
		}
	}
	return false
}

func exportDependency(volume string) error {
	for _, p := range []string{"smb", "ftp", "nfs"} {
		if usesPool(filepath.Join(sharing.Runtime, p), volume) {
			return fmt.Errorf("仍有 %s 共享绑定或无法确认绑定状态，请在共享协议中撤销授权并检查服务日志", strings.ToUpper(p))
		}
	}
	return nil
}

// ReleaseExportRoots is the package removal path. Only after systemd has
// stopped both grant writers and every reader may we drop the private binds.
// Never unmount the source directories or change another NFS service.
func ReleaseExportRoots(ctx context.Context) error {
	if os.Geteuid() != 0 || !appliance.Enabled() {
		return os.ErrPermission
	}
	st, e := os.Lstat(sharing.Runtime)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || st.Mode() != os.ModeDir|0700 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return os.ErrPermission
	}
	for _, unit := range []string{"zslm-nas.service", "zslm-nas-agent.service", exportUnit("smb"), exportUnit("ftp"), exportUnit("nfs")} {
		data, e := (commands{}).run(ctx, 5*time.Second, nil, systemctl, "show", "--value", "--property=ActiveState", unit)
		state := strings.TrimSpace(string(data))
		if e != nil || (state != "inactive" && state != "failed") {
			return fmt.Errorf("请先确认 %s 已停止", unit)
		}
	}
	for _, p := range []string{"smb", "ftp", "nfs"} {
		if p == "nfs" && !serverStopped() {
			if _, e := os.Lstat(filepath.Join(sharing.Runtime, p)); !os.IsNotExist(e) {
				return errors.New("仍有 NFS 线程运行，未清理共享绑定")
			}
		}
		if e := clearExportRoot(p); e != nil {
			return e
		}
	}
	return os.Remove(sharing.Runtime)
}
