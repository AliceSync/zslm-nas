package host

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/AliceSync/zslm-nas/internal/local"
	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
	"github.com/AliceSync/zslm-nas/internal/sharing"
	"github.com/AliceSync/zslm-nas/internal/vault"
)

func exportListening(p, host string) bool {
	addr, e := netip.ParseAddr(host)
	if e != nil || !addr.Is4() {
		return false
	}
	a := addr.As4()
	port := map[string]int{"ftp": 21, "smb": 445, "nfs": 2049}[p]
	expected := fmt.Sprintf("%02X%02X%02X%02X:%04X", a[3], a[2], a[1], a[0], port)
	b, e := os.ReadFile("/proc/net/tcp")
	if e != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 3 && fields[1] == expected && fields[3] == "0A" {
			return true
		}
	}
	return false
}

func (m *Machine) prepareExportRoot(p string, list []model.Share) error {
	files, e := sharing.Files(p, list, m.uid, m.gid)
	if e != nil {
		return e
	}
	if e = os.Mkdir(sharing.Runtime, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	info, e := os.Lstat(sharing.Runtime)
	if e != nil || info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return os.ErrPermission
	}
	base := filepath.Join(sharing.Runtime, p)
	box := filepath.Join(base, "box")
	if e = os.Mkdir(base, 0700); e != nil {
		return e
	}
	for _, dir := range []string{"usr", "etc", "srv", "dev", "proc", "sys", "run", "empty", "var", "tmp"} {
		if e = os.MkdirAll(filepath.Join(box, dir), 0755); e != nil {
			return e
		}
	}
	for _, name := range []string{"bin", "sbin", "lib", "lib64"} {
		if e = os.Symlink("usr/"+name, filepath.Join(box, name)); e != nil {
			return e
		}
	}
	if e = os.Symlink("/run", filepath.Join(box, "var/run")); e != nil {
		return e
	}
	var pools []string
	for _, g := range list {
		volume, _, _ := strings.Cut(g.Root[1:], "/")
		if !slices.Contains(pools, volume) {
			pools = append(pools, volume)
		}
	}
	if e = secure.Save(filepath.Join(base, "volumes.json"), pools); e != nil {
		return e
	}
	for _, view := range sharing.Views(p, list) {
		dir := filepath.Join(box, "srv", view.Dir)
		if view.Dir != "" {
			if e = os.Mkdir(dir, 0755); e != nil {
				return e
			}
		}
		for _, g := range view.Grants {
			if e = m.bindExport(g, filepath.Join(dir, sharing.MountName(g))); e != nil {
				return fmt.Errorf("准备只读共享 %s 失败：%w", g.Name, e)
			}
		}
	}
	switch p {
	case "ftp":
		if e = m.ftpsKey(base, box); e != nil {
			return e
		}
	case "smb":
		for _, sub := range []string{"private", "state", "lock", "cache", "ncalrpc"} {
			if e = os.MkdirAll(filepath.Join(box, "state/samba", sub), 0700); e != nil {
				return e
			}
		}
	case "nfs":
		if !serverStopped() {
			return errors.New("另一个 NFS 服务器正在运行")
		}
		for _, sub := range []string{"v4recovery", "sm", "sm.bak", "rpc_pipefs"} {
			if e = os.MkdirAll(filepath.Join(box, "var/lib/nfs", sub), 0755); e != nil {
				return e
			}
		}
	}
	for name, body := range files {
		dest := filepath.Join(box, name)
		if !filepath.IsLocal(name) || strings.Contains(name, "..") {
			return os.ErrPermission
		}
		if e = os.MkdirAll(filepath.Dir(dest), 0755); e != nil {
			return e
		}
		mode := os.FileMode(0644)
		if strings.HasSuffix(name, "/smbpasswd") || name == "etc/shadow" {
			mode = 0600
		}
		if e = os.WriteFile(dest, []byte(body), mode); e != nil {
			return e
		}
	}
	return nil
}

func (m *Machine) ftpsKey(base, box string) error {
	dir := filepath.Join(m.db, "ftps")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	pair, e := secure.NewWebTLS(dir, "", "")
	if e != nil || pair.Status().Volatile {
		return errors.New("无法保存专用 FTPS 证书")
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(box, "etc", "ftps-"+name), b, 0600); e != nil {
			return e
		}
	}
	return os.WriteFile(filepath.Join(base, "fingerprint"), []byte(pair.Status().Fingerprint), 0600)
}

// Bind the verified descriptor, never an interpolated user path. A
// non-recursive bind excludes other filesystems mounted below the share.
func (m *Machine) bindExport(g model.Share, dest string) error {
	d, e := vault.OpenShareDir(m.volumes, g.Root, func(vol string, f *os.File) error {
		st, err := f.Stat()
		var v Volume
		if err != nil || !volumeName.MatchString(vol) || secure.Load(m.recordFile(vol), &v) != nil ||
			v.Name != vol || v.Stage != "ready" || !m.registry.Match(vol, st, m.uid, m.gid, v.RegistrationID()) {
			return local.ErrVolume
		}
		return nil
	})
	if e != nil {
		return e
	}
	defer d.Close()
	before, e := d.Stat()
	if e != nil || !before.IsDir() || int(before.Sys().(*syscall.Stat_t).Uid) != m.uid {
		return os.ErrPermission
	}
	if e = os.Mkdir(dest, 0700); e != nil {
		return e
	}
	if e = syscall.Mount(fmt.Sprintf("/proc/self/fd/%d", d.Fd()), dest, "", syscall.MS_BIND, ""); e != nil {
		return e
	}
	runtime.KeepAlive(d)
	const safe = syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC
	if e = syscall.Mount("", dest, "", syscall.MS_BIND|syscall.MS_REMOUNT|safe, ""); e != nil {
		return e
	}
	after, e := os.Lstat(dest)
	var stat syscall.Statfs_t
	if e != nil || !os.SameFile(before, after) || syscall.Statfs(dest, &stat) != nil || stat.Flags&safe != safe {
		return errors.New("共享目录绑定或只读标记不匹配")
	}
	return nil
}

// Never recursively delete a mounted tree. Only remove our fixed, private
// runtime directory after a second independent mount table check.
func clearExportRoot(p string) error {
	if !model.NativeShare(p) {
		return os.ErrPermission
	}
	base := filepath.Join(sharing.Runtime, p)
	st, e := os.Lstat(base)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || st.Mode() != os.ModeDir|0700 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return os.ErrPermission
	}
	prefix := filepath.Join(base, "box", "srv")
	for pass := 0; pass < 2; pass++ {
		table, e := os.ReadFile("/proc/self/mountinfo")
		if e != nil || len(table) == 0 {
			return errors.New("无法读取挂载状态")
		}
		for _, line := range strings.Split(strings.TrimSpace(string(table)), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 6 {
				return errors.New("无法解析挂载状态")
			}
			dir := fields[4]
			if !model.Under(base, dir) {
				continue
			}
			parent := filepath.Dir(dir)
			valid := parent == prefix && p != "nfs"
			if p == "nfs" {
				view := filepath.Base(parent)
				valid = filepath.Dir(parent) == prefix && strings.HasPrefix(view, "v") && secure.Hex(view[1:], 2)
			}
			if pass != 0 || !valid || !model.Name(filepath.Base(dir)) {
				return errors.New("服务目录存在未释放的挂载，已保留现场")
			}
			if e = syscall.Unmount(dir, 8 /* UMOUNT_NOFOLLOW */); e != nil {
				return fmt.Errorf("共享仍被使用：%w", e)
			}
		}
	}
	return os.RemoveAll(base)
}
