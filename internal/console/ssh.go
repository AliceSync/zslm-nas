// Package console provides session-bound streams for local OpenSSH and RFB.
package console

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func ioctl(f *os.File, code uintptr, arg unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), code, uintptr(arg))
	runtime.KeepAlive(f)
	if e != 0 {
		return e
	}
	return nil
}
func pty() (*os.File, *os.File, error) {
	master, e := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, nil, e
	}
	var id, zero uint32
	if e = ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&zero)); e == nil {
		e = ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&id))
	}
	if e != nil {
		master.Close()
		return nil, nil, e
	}
	slave, e := os.OpenFile(fmt.Sprintf("/dev/pts/%d", id), os.O_RDWR|syscall.O_NOCTTY, 0)
	if e != nil {
		master.Close()
		return nil, nil, e
	}
	return master, slave, nil
}

type term struct {
	*os.File
	proc *os.Process
	once sync.Once
}

func (t *term) Resize(cols, rows int) error {
	if cols < 20 || rows < 5 || cols > 320 || rows > 140 {
		return errors.New("终端尺寸超限")
	}
	size := [4]uint16{uint16(rows), uint16(cols)}
	return ioctl(t.File, syscall.TIOCSWINSZ, unsafe.Pointer(&size))
}
func (t *term) Close() error {
	t.once.Do(func() {
		t.File.Close()
		if t.proc != nil {
			t.proc.Kill()
		}
	})
	return nil
}

func hostKeys(dir string) (string, error) {
	var keys strings.Builder
	for _, alg := range []string{"ed25519", "ecdsa", "rsa"} {
		b, e := os.ReadFile(filepath.Join(dir, "ssh_host_"+alg+"_key.pub"))
		if e != nil {
			continue
		}
		fields := strings.Fields(string(b))
		if len(fields) < 2 || fields[0] != "ssh-ed25519" && fields[0] != "ssh-rsa" && !strings.HasPrefix(fields[0], "ecdsa-sha2-") {
			continue
		}
		if _, e = base64.StdEncoding.DecodeString(fields[1]); e != nil {
			continue
		}
		fmt.Fprintf(&keys, "127.0.0.1 %s %s\n", fields[0], fields[1])
	}
	if keys.Len() == 0 {
		return "", errors.New("无法读取本机 SSH 主机公钥，拒绝连接")
	}
	return keys.String(), nil
}
func sshArgs(name, pin, identity string) []string {
	return []string{"-F", "/dev/null", "-tt", "-p", "22",
		"-o", "UserKnownHostsFile=" + pin, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
		"-o", "EnableEscapeCommandline=no", "-o", "EscapeChar=none",
		"-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
		"-o", "PermitLocalCommand=no", "-o", "IdentityAgent=none", "-i", identity,
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey",
		"-o", "PasswordAuthentication=no", "-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3",
		"-l", name, "127.0.0.1"}
}

// localLogin checks the local account and login shell, independently of sshd.
// This also excludes high-numbered Debian service users such as libvirt-qemu.
func localLogin(name string, passwd, shells []byte, self int) bool {
	if !model.Name(name) || name == "root" {
		return false
	}
	for _, row := range strings.Split(string(passwd), "\n") {
		parts := strings.Split(row, ":")
		if len(parts) != 7 || parts[0] != name {
			continue
		}
		uid, err := strconv.Atoi(parts[2])
		sh := parts[6]
		if err != nil || uid < 1000 || uid >= 60000 || uid == self || !filepath.IsAbs(sh) || filepath.Base(sh) == "false" || filepath.Base(sh) == "nologin" {
			return false
		}
		for _, line := range strings.Split(string(shells), "\n") {
			if strings.TrimSpace(line) == sh {
				return true
			}
		}
		return false
	}
	return false
}

func SSH(ctx context.Context, name string, cols, rows int, authorize func(string) error) (io.ReadWriteCloser, error) {
	if !model.Name(name) || name == "root" {
		return nil, errors.New("只允许本机普通 Linux 账户")
	}
	passwd, e1 := os.ReadFile("/etc/passwd")
	shells, e2 := os.ReadFile("/etc/shells")
	if e1 != nil || e2 != nil || !localLogin(name, passwd, shells, os.Getuid()) {
		return nil, errors.New("仅限 UID 1000–59999 且拥有有效登录 Shell 的本机普通账户")
	}
	keys, e := hostKeys("/etc/ssh")
	if e != nil {
		return nil, e
	}
	if authorize == nil {
		return nil, os.ErrPermission
	}
	dir, e := os.MkdirTemp("/run/zslm-nas-plugins", "console-")
	if e != nil {
		return nil, e
	}
	cleanup := true
	defer func() {
		if cleanup {
			os.RemoveAll(dir)
		}
	}()
	pin, key := filepath.Join(dir, "known_hosts"), filepath.Join(dir, "login")
	if e = os.WriteFile(pin, []byte(keys), 0600); e != nil {
		return nil, e
	}
	gen, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	keygen := exec.CommandContext(gen, "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "web-terminal", "-f", key)
	keygen.Env = []string{"HOME=/nonexistent", "LANG=C", "PATH=/usr/bin:/bin"}
	if e = keygen.Run(); e != nil {
		return nil, errors.New("无法生成终端临时身份")
	}
	pub, e := os.ReadFile(key + ".pub")
	if e != nil {
		return nil, e
	}
	if e = authorize(strings.TrimSpace(string(pub))); e != nil {
		return nil, e
	}
	master, slave, e := pty()
	if e != nil {
		return nil, e
	}
	defer slave.Close()
	t := &term{File: master}
	if e = t.Resize(cols, rows); e != nil {
		master.Close()
		return nil, e
	}
	c := exec.Command("/usr/bin/ssh", sshArgs(name, pin, key)...)
	c.Dir = "/"
	c.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "LANG=C.UTF-8", "TERM=xterm-256color", "SSH_ASKPASS_REQUIRE=never"}
	c.Stdin = slave
	c.Stdout = slave
	c.Stderr = slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0, Pdeathsig: syscall.SIGKILL}
	if e = c.Start(); e != nil {
		master.Close()
		return nil, e
	}
	t.proc = c.Process
	cleanup = false
	expiry := time.AfterFunc(30*time.Second, func() { os.RemoveAll(dir) })
	go func() {
		c.Wait()
		if expiry.Stop() {
			os.RemoveAll(dir)
		}
	}()
	return t, nil
}

// Demo is a small line-oriented simulator. It does not spawn any command.
func Demo() io.ReadWriteCloser {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		r := bufio.NewReader(b)
		prompt := func() { io.WriteString(b, "\x1b[36mguest@zslm\x1b[0m:~$ ") }
		io.WriteString(b, "作死Nas · 离线演示终端\r\n仅支持 help、date、whoami、ls、clear、exit。没有连接主机。\r\n")
		prompt()
		line := []rune{}
		for {
			ch, _, e := r.ReadRune()
			if e != nil {
				return
			}
			switch ch {
			case 3:
				line = nil
				io.WriteString(b, "^C\r\n")
				prompt()
			case 127, 8:
				if len(line) > 0 {
					line = line[:len(line)-1]
					io.WriteString(b, "\b \b")
				}
			case '\r', '\n':
				io.WriteString(b, "\r\n")
				switch strings.TrimSpace(string(line)) {
				case "exit":
					return
				case "clear":
					io.WriteString(b, "\x1b[2J\x1b[H")
				case "ls":
					io.WriteString(b, "local/  ocean/\r\n")
				case "date":
					io.WriteString(b, time.Now().Format(time.RFC3339)+"\r\n")
				case "whoami":
					io.WriteString(b, "guest\r\n")
				case "help":
					io.WriteString(b, "help  date  whoami  ls  clear  exit\r\n")
				case "":
				default:
					io.WriteString(b, "演示模式不执行系统命令。\r\n")
				}
				line = nil
				prompt()
			default:
				if ch >= 32 && len(line) < 256 {
					line = append(line, ch)
					io.WriteString(b, string(ch))
				}
			}
		}
	}()
	return a
}
