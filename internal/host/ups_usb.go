package host

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/AliceSync/zslm-nas/internal/ups"
)

const (
	upsDriver = "/usr/lib/nut/usbhid-ups"
	upsUnit   = "zslm-nas-ups.service"
	upsConfig = "/run/zslm-nas-ups-conf"
	upsSocket = "/run/zslm-nas-ups/usbhid-ups-zslm"
	nutRules  = "/usr/lib/udev/rules.d/62-nut-usbups.rules"
)

type USBPowerDevice struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Accept only a pair explicitly identified as usbhid-ups by Debian's NUT
// device list. Do not present keyboards, USB disks or unsupported drivers.
var nutHID = regexp.MustCompile(`^ATTR\{idVendor\}=="([0-9a-f]{4})", ATTR\{idProduct\}=="([0-9a-f]{4})", MODE="66[04]", GROUP="nut"$`)

func supportedHID(rules string) map[string]bool {
	ids := map[string]bool{}
	next := false
	for _, row := range strings.Split(rules, "\n") {
		row = strings.TrimSpace(row)
		if next {
			if match := nutHID.FindStringSubmatch(row); len(match) == 3 {
				ids[match[1]+":"+match[2]] = true
			}
		}
		next = strings.HasPrefix(row, "#") && strings.HasSuffix(row, " - usbhid-ups")
	}
	return ids
}
func powerDevices() []USBPowerDevice {
	raw, e := os.ReadFile(nutRules)
	if e != nil {
		return nil
	}
	ids := supportedHID(string(raw))
	paths, _ := filepath.Glob("/sys/bus/usb/devices/*/idVendor")
	var devices []USBPowerDevice
	dup := map[string]bool{}
	for _, path := range paths {
		dir := filepath.Dir(path)
		id := field(path) + ":" + field(dir+"/idProduct")
		if !ids[id] {
			continue
		}
		if slices.ContainsFunc(devices, func(d USBPowerDevice) bool { return d.ID == id }) {
			dup[id] = true
			continue
		}
		label := field(dir+"/manufacturer") + " " + field(dir+"/product")
		label = strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, label))
		if len(label) > 180 {
			label = "USB HID UPS"
		}
		devices = append(devices, USBPowerDevice{id, label})
	}
	// A VID/PID pair cannot identify which of two identical units supplies
	// this machine. Leave such installations to a separate NUT server.
	return slices.DeleteFunc(devices, func(d USBPowerDevice) bool { return dup[d.ID] })
}
func poweredBy(id string) bool {
	return slices.ContainsFunc(powerDevices(), func(d USBPowerDevice) bool { return d.ID == id })
}

func driverConfig(p ups.Policy) ([]byte, error) {
	if p.Mode != "usb" || p.Validate() != nil {
		return nil, os.ErrInvalid
	}
	vendor, product, _ := strings.Cut(p.USB, ":")
	return []byte(fmt.Sprintf("# managed by zslm-nas\n[zslm]\n  driver = usbhid-ups\n  port = auto\n  vendorid = %s\n  productid = %s\n", vendor, product)), nil
}
func (m *Machine) setDriver(p ups.Policy) error {
	ctx := context.Background()
	if p.Mode != "usb" {
		_, err := m.r.run(ctx, 12*time.Second, nil, systemctl, "stop", upsUnit)
		if err == nil {
			_ = os.Remove(upsConfig + "/ups.conf")
		}
		return err
	}
	content, err := driverConfig(p)
	if err != nil {
		return err
	}
	if !available(upsDriver) {
		return errors.New("请先安装 Debian 的 nut-server 软件包")
	}
	if err = os.MkdirAll(upsConfig, 0755); err != nil {
		return err
	}
	if err = publishSystemConfig(upsConfig+"/ups.conf", content, 0644, 0); err != nil {
		return err
	}
	_, err = m.r.run(ctx, 12*time.Second, nil, systemctl, "restart", upsUnit)
	return err
}

func driverPeer(c *net.UnixConn) error {
	acct, e := user.Lookup("nut")
	if e != nil {
		return e
	}
	id, e := strconv.ParseUint(acct.Uid, 10, 32)
	if e != nil || id == 0 {
		return os.ErrPermission
	}
	fd, e := c.SyscallConn()
	if e != nil {
		return e
	}
	var cred *syscall.Ucred
	if e = fd.Control(func(f uintptr) { cred, _ = syscall.GetsockoptUcred(int(f), syscall.SOL_SOCKET, syscall.SO_PEERCRED) }); e != nil {
		return e
	}
	if cred == nil || cred.Uid != uint32(id) || cred.Pid <= 1 {
		return os.ErrPermission
	}
	exe, e := os.Readlink(fmt.Sprintf("/proc/%d/exe", cred.Pid))
	if e != nil || exe != upsDriver {
		return os.ErrPermission
	}
	return nil
}
func readPower(ctx context.Context, p ups.Policy) (ups.Reading, error) {
	if p.Mode == "network" {
		return ups.ReadNetwork(ctx, p)
	}
	if p.Mode != "usb" || p.Validate() != nil || !poweredBy(p.USB) {
		return ups.Reading{}, errors.New("未找到唯一匹配的 USB UPS，请检查连接和设备型号")
	}
	c, e := net.DialTimeout("unix", upsSocket, 2*time.Second)
	if e != nil {
		return ups.Reading{}, errors.New("UPS 驱动尚未就绪，请检查供电、USB 权限和驱动日志")
	}
	defer c.Close()
	if e = driverPeer(c.(*net.UnixConn)); e != nil {
		return ups.Reading{}, errors.New("无法验证本机 UPS 驱动身份")
	}
	r, e := ups.ReadDriver(c)
	return r, e
}
