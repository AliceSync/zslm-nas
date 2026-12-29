package appliance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/AliceSync/zslm-nas/internal/model"
	"github.com/AliceSync/zslm-nas/internal/secure"
)

const adminGroup = "zslm-nas-admin"
const noLogin = "/usr/sbin/nologin"

var errIdentity = errors.New("系统账户与登记信息不一致，请在本机控制台核对")

type identity struct {
	Name    string
	Owner   string
	UID     int
	Enabled bool
	Key     string
}

// Never take ownership of an existing Debian user with the same short name.
func Login(user string) string {
	if !model.Name(user) || user == "root" {
		return ""
	}
	if len(user) > 27 {
		user = user[:10] + "-" + secure.Digest(user)[:16]
	}
	return "gna-" + user
}
func validKey(k string) (string, error) {
	if k == "" {
		return "", nil
	}
	parts := strings.Fields(strings.TrimSpace(k))
	if len(parts) >= 2 && parts[0] == "ssh-ed25519" && len(k) <= 512 && !strings.ContainsAny(k, "\r\n\x00") {
		body, e := base64.StdEncoding.Strict().DecodeString(parts[1])
		if e == nil && len(body) == 51 && bytes.Equal(body[:19], []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")) && !bytes.Equal(body[19:], make([]byte, 32)) {
			return "ssh-ed25519 " + parts[1], nil
		}
	}
	return "", errors.New("只接受一条无选项的 OpenSSH Ed25519 公钥")
}

// hostFingerprint reads only OpenSSH's public Ed25519 key. It is a hint for
// verification on a second channel, never a reason to trust an unknown key.
func (m *Engine) hostFingerprint() string {
	f, err := os.OpenFile(m.path("/etc/ssh/ssh_host_ed25519_key.pub"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > 4096 {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return ""
	}
	k, err := validKey(strings.TrimSpace(string(raw)))
	if err != nil || k == "" {
		return ""
	}
	wire, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(k, "ssh-ed25519 "))
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(wire)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(hash[:])
}

func Credentials(password, key string) (string, error) {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < 8 || len(password) > 128 || strings.TrimSpace(password) == "" || strings.ContainsAny(password, ":\x00\r\n") {
		return "", errors.New("系统密码至少 8 个字符、最多 128 字节，不能包含冒号、换行或空字符")
	}
	return validKey(strings.TrimSpace(key))
}

func (m *Engine) idFile(name string) string { return m.file("identity-" + name + ".json") }
func (m *Engine) localUser(name string) (int, string, error) {
	raw, e := os.ReadFile(m.path("/etc/passwd"))
	if e != nil {
		return 0, "", e
	}
	uid := 0
	shell := ""
	for _, line := range strings.Split(string(raw), "\n") {
		cols := strings.Split(line, ":")
		if cols[0] != name {
			continue
		}
		if len(cols) != 7 || uid != 0 || cols[5] != "/home/"+name || cols[4] != "ZslmNAS-"+name {
			return 0, "", errIdentity
		}
		uid, e = strconv.Atoi(cols[2])
		if e != nil || uid < 1000 || uid >= 60000 {
			return 0, "", errIdentity
		}
		shell = cols[6]
	}
	return uid, shell, nil
}
func (m *Engine) lookup(user string) (identity, error) {
	name := Login(user)
	if name == "" {
		return identity{}, errIdentity
	}
	id := identity{Name: name, Owner: user}
	uid, shell, e := m.localUser(name)
	if e != nil {
		return identity{}, e
	}
	e = secure.Load(m.idFile(name), &id)
	if errors.Is(e, os.ErrNotExist) && uid == 0 {
		return id, nil
	}
	if e != nil || id.Name != name || id.Owner != user || id.UID != uid || uid == 0 || shell != "/bin/bash" && shell != noLogin {
		return identity{}, errIdentity
	}
	if id.Enabled && shell != "/bin/bash" {
		id.Enabled = false
	}
	return id, nil
}

func (m *Engine) locked(ctx context.Context) bool {
	// Test effective configuration, including per-user overrides, in addition
	// to requiring the managed sshd file with no Include or Match directives.
	raw, e := os.ReadFile(m.path("/etc/ssh/sshd_config"))
	if e != nil || !strings.HasPrefix(string(raw), "# ZSLM NAS managed sshd v1\n") {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && (strings.EqualFold(fields[0], "Match") || strings.EqualFold(fields[0], "Include")) {
			return false
		}
	}
	s, e := m.quick(ctx, "/usr/sbin/sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1")
	if e != nil {
		return false
	}
	lines := "\n" + s + "\n"
	return strings.Contains(lines, "\npermitrootlogin no\n") && strings.Contains(lines, "\ndenyusers root\n") && strings.Contains(lines, "\nallowgroups "+adminGroup+"\n")
}
func (m *Engine) disable(ctx context.Context, id identity) error {
	if id.UID == 0 {
		return nil
	}
	if _, e := m.quick(ctx, "/usr/sbin/usermod", "--lock", "--expiredate", "1970-01-02", "--groups", "", "--shell", noLogin, id.Name); e != nil {
		return e
	}
	// sshd uses the root-owned key directory exclusively. Removing a stale
	// key can be retried after the password, group and expiry gates are closed.
	if e := os.Remove(m.path("/etc/zslm-nas/keys/" + id.Name)); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e := os.Remove(m.consoleFile(id.Name)); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	id.Enabled = false
	id.Key = ""
	if err := secure.Save(m.idFile(id.Name), id); err != nil {
		return err
	}
	// An inactive account has no logind user object. For an active session,
	// fail visibly if it remains alive instead of reporting a completed revocation.
	slice := "user-" + strconv.Itoa(id.UID) + ".slice"
	state, err := m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", slice)
	if err == nil && (state == "inactive" || state == "failed") {
		return nil
	}
	if _, err = m.quick(ctx, "/usr/bin/loginctl", "terminate-user", id.Name); err != nil {
		if state, x := m.quick(ctx, systemctl, "show", "--property=ActiveState", "--value", slice); x != nil || state != "inactive" && state != "failed" {
			return errors.New("已停用系统登录，但会话终止未确认，请核对本机登录会话")
		}
	}
	return nil
}
func (m *Engine) identity(ctx context.Context, r Request) error {
	if Login(r.User) == "" {
		return errIdentity
	}
	id, e := m.lookup(r.User)
	if e != nil {
		return e
	}
	if r.Action == "revoke" {
		return m.disable(ctx, id)
	}
	switch r.Action {
	case "suspend":
		if id.UID == 0 {
			return nil
		}
		if err := m.disable(ctx, id); err != nil {
			return err
		}
		id.Enabled = false
		return secure.Save(m.idFile(id.Name), id)
	case "sync":
		r.Key = id.Key
		r.Action = "activate"
	case "public-key":
		if !id.Enabled || !m.locked(ctx) {
			return os.ErrPermission
		}
		k, err := validKey(strings.TrimSpace(r.Key))
		if err != nil {
			return err
		}
		if err = m.setPublicKey(id.Name, k); err != nil {
			return err
		}
		id.Key = k
		if err = secure.Save(m.idFile(id.Name), id); err != nil {
			_ = m.disable(ctx, id)
			return err
		}
		return nil
	case "console-key":
		return m.consoleKey(ctx, id, r.Key)
	}
	if r.Action != "activate" {
		return os.ErrPermission
	}
	k, e := Credentials(r.Secret, r.Key)
	if e != nil {
		return e
	}
	if !m.locked(ctx) {
		return errors.New("SSH 缺少受管的禁止 root 登录策略，已停止账户激活")
	}
	if id.UID == 0 {
		home := "/home/" + id.Name
		if _, e = os.Lstat(m.path(home)); !errors.Is(e, os.ErrNotExist) {
			return errIdentity
		}
		_, e = m.quick(ctx, "/usr/sbin/useradd", "--create-home", "--user-group", "--home-dir", home, "--shell", noLogin, "--comment", "ZslmNAS-"+id.Name, "--expiredate", "1970-01-02", "-K", "UMASK=077", id.Name)
		if e != nil {
			return e
		}
		uid, sh, err := m.localUser(id.Name)
		if err != nil || uid == 0 || sh != noLogin {
			return errIdentity
		}
		id.UID = uid
		if e = secure.Save(m.idFile(id.Name), id); e != nil {
			return e
		}
	}
	// The only place a system password enters the OS is a pipe into chpasswd.
	// No password, hash or authorized_keys option is accepted on the command line.
	if _, e = m.run(ctx, 35*time.Second, strings.NewReader(id.Name+":"+r.Secret+"\n"), "/usr/sbin/chpasswd"); e != nil {
		return e
	}
	if e = m.setPublicKey(id.Name, k); e != nil {
		_ = m.disable(ctx, id)
		return e
	}
	if _, e = m.quick(ctx, "/usr/sbin/usermod", "--expiredate", "", "--shell", "/bin/bash", "--groups", adminGroup, id.Name); e != nil {
		if !id.Enabled {
			_ = m.disable(ctx, id)
		}
		return e
	}
	id.Enabled = true
	id.Key = k
	if e = secure.Save(m.idFile(id.Name), id); e != nil {
		if revoke := m.disable(ctx, id); revoke != nil {
			return fmt.Errorf("登记和自动停用均失败，须本机排查 %s", id.Name)
		}
		return e
	}
	if err := secure.Replace(m.file("enrolled"), []byte("1\n")); err != nil {
		return err
	}
	return nil
}
func (m *Engine) setPublicKey(name, k string) error {
	path := m.path("/etc/zslm-nas/keys/" + name)
	if k != "" {
		return publicFile(path, []byte(k+"\n"))
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
func publicFile(path string, data []byte) error {
	// Parent directories here are fixed and root-owned. The files contain
	// either an SSH public key or validated, credential-free proxy addresses.
	if st, e := os.Lstat(path); e == nil && !st.Mode().IsRegular() {
		return errors.New("拒绝替换异常系统文件")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		return e
	}
	if e := secure.Replace(path, data); e != nil {
		return e
	}
	return os.Chmod(path, 0644)
}
