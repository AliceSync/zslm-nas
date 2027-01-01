//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	live     = "/run/zslm-nas-installer"
	target   = live + "/target"
	pristine = live + "/pristine"
	esp      = target + "/boot/efi"
)

func read(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

func liveSource() (string, error) {
	var root, media syscall.Statfs_t
	var st syscall.Stat_t
	source := read(live + "/source")
	cmd := " " + read("/proc/cmdline") + " "
	if os.Getuid() != 0 || os.Getppid() != 1 || !strings.Contains(cmd, " boot=zslmnas ") ||
		!strings.Contains(cmd, " init=/run/zslm-nas-installer/start ") || !majorMinor.MatchString(source) ||
		syscall.Statfs("/", &root) != nil || root.Type != 0x73717368 || root.Flags&1 == 0 ||
		syscall.Statfs(live+"/media", &media) != nil || media.Type != 0x9660 || media.Flags&1 == 0 ||
		syscall.Stat(live+"/media", &st) != nil || number(st.Dev) != source {
		return "", errors.New("仅允许从 作死Nas 安装介质启动")
	}
	return source, nil
}

// No shell, interpolated arguments or inherited configuration. Even on
// failure, wpa_supplicant and tool output stay off the console and disk.
func run(limit time.Duration, stdin, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=" + live}
	cmd.WaitDelay = 2 * time.Second
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	switch name {
	case "lsblk", "blkid", "iw", "wpa_cli":
		cmd.Stdout = &out
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s 超时", name)
		}
		return nil, fmt.Errorf("%s 失败 (%v)", name, err)
	}
	return out.Bytes(), nil
}

func command(name string, args ...string) error {
	_, err := run(5*time.Minute, "", name, args...)
	return err
}

func volumeID(device string) (string, error) {
	out, err := run(10*time.Second, "", "blkid", "-p", "-s", "UUID", "-o", "value", device)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(out))
	if !regexp.MustCompile(`^[A-Fa-f0-9-]{9,36}$`).MatchString(s) {
		return "", errors.New("无法识别新分区")
	}
	return s, nil
}

func bootConfig(root, system, efi string) error {
	old := strings.Fields(read(root + "/etc/fstab"))
	if len(old) < 2 || old[1] != "/" || !strings.HasPrefix(old[0], "UUID=") {
		return errors.New("原始挂载配置无效")
	}
	id := old[0][5:]
	grub := root + "/boot/grub/grub.cfg"
	menu := read(grub)
	if len(id) != 36 || !strings.Contains(menu, "root=UUID="+id) {
		return errors.New("原始启动配置无效")
	}
	fstab := fmt.Sprintf("UUID=%s / ext4 errors=remount-ro 0 1\nUUID=%s /boot/efi vfat umask=0077 0 2\n", system, efi)
	if err := os.WriteFile(root+"/etc/fstab", []byte(fstab), 0644); err != nil {
		return err
	}
	return os.WriteFile(grub, []byte(strings.ReplaceAll(menu, id, system)+"\n"), 0644)
}

func (d disk) partition() error {
	layout, e := d.table()
	if e != nil {
		return e
	}
	if err := d.check(d.path(), true); err != nil {
		return err
	}
	targets, err := d.memberTargets()
	if err != nil {
		return err
	}
	if len(targets) > 0 {
		paths := make([]string, 0, len(targets))
		for _, target := range targets {
			paths = append(paths, target.path())
			if err := target.check(target.path(), true); err != nil {
				return err
			}
		}
		if err := command("wipefs", append([]string{"--lock=yes", "--all", "--"}, paths...)...); err != nil {
			return err
		}
		if err := command("udevadm", "settle", "--timeout=30"); err != nil {
			return err
		}
		if err := d.check(d.path(), true); err != nil {
			return err
		}
	}
	if _, err := run(time.Minute, layout, "sfdisk", "--lock=yes", "--wipe", "always", "--wipe-partitions", "always", d.path()); err != nil {
		return err
	}
	if err := command("udevadm", "settle", "--timeout=30"); err != nil {
		return err
	}
	for _, i := range []int{2, 3} {
		if err := d.check(d.part(i), true); err != nil {
			return err
		}
		if i == 2 {
			if err := command("mkfs.fat", "-F32", "-n", "ZSLMNAS_EFI", d.part(2)); err != nil {
				return err
			}
		} else {
			if err := command("mkfs.ext4", "-q", "-b", "4096", "-m", "2", "-L", "ZSLMNAS_SYSTEM", d.part(3)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d disk) populate(n network, stage func(int)) (result error) {
	for _, dir := range []string{target, pristine} {
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	mounts := []string{}
	mount := func(src, dst, fs string, flags uintptr, data string) error {
		if err := syscall.Mount(src, dst, fs, flags, data); err != nil {
			return fmt.Errorf("挂载 %s 失败 (%v)", dst, err)
		}
		mounts = append(mounts, dst)
		return nil
	}
	defer func() {
		syscall.Sync()
		for i := len(mounts) - 1; i >= 0; i-- {
			if err := syscall.Unmount(mounts[i], 0); err != nil && result == nil {
				result = fmt.Errorf("无法卸载 %s", mounts[i])
			}
		}
	}()
	if err := d.check(d.part(3), true); err != nil {
		return err
	}
	if err := mount(d.part(3), target, "ext4", 0, ""); err != nil {
		return err
	}
	// A non-recursive bind excludes /run (including Wi-Fi credentials and
	// the destination), /dev, /proc, /sys and live udev rule overrides.
	if err := mount("/", pristine, "", syscall.MS_BIND, ""); err != nil {
		return err
	}
	if _, err := run(90*time.Minute, "", "cp", "-ax", pristine+"/.", target+"/"); err != nil {
		return err
	}
	stage(3)
	if err := d.check(d.part(2), true); err != nil {
		return err
	}
	if err := mount(d.part(2), esp, "vfat", 0, "umask=0077"); err != nil {
		return err
	}
	sysID, err := volumeID(d.part(3))
	if err != nil {
		return err
	}
	efiID, err := volumeID(d.part(2))
	if err != nil {
		return err
	}
	if err = bootConfig(target, sysID, efiID); err != nil {
		return err
	}
	if d.systemGiB > 0 {
		if err = d.check(d.part(4), true); err != nil {
			return err
		}
		b, e := run(10*time.Second, "", "lsblk", "-dnro", "PARTUUID", d.part(4))
		id := strings.TrimSpace(string(b))
		if e != nil || !regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$").MatchString(id) {
			return errors.New("数据分区标识核验失败")
		}
		if err = os.WriteFile(target+"/etc/zslm-nas/data-partition", []byte(id+"\n"), 0600); err != nil {
			return err
		}
	}
	if err = n.write(target); err != nil {
		return err
	}
	if err = command("grub-script-check", target+"/boot/grub/grub.cfg"); err != nil {
		return err
	}
	stage(4)
	if err = d.check(d.path(), false); err != nil {
		return err
	}
	boot := "--boot-directory=" + target + "/boot"
	if err = command("grub-install", "--target=i386-pc", boot, "--no-floppy", "--recheck", d.path()); err != nil {
		return err
	}
	if err = d.check(d.path(), false); err != nil {
		return err
	}
	if err = command("grub-install", "--target=x86_64-efi", boot, "--efi-directory="+esp, "--no-nvram", "--no-uefi-secure-boot", "--removable"); err != nil {
		return err
	}
	for _, name := range []string{esp + "/EFI/BOOT/BOOTX64.EFI", target + "/usr/bin/zslm-nas", target + "/boot/grub/i386-pc/core.img"} {
		if st, err := os.Stat(name); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return errors.New("系统文件不完整")
		}
	}
	stage(5)
	return nil
}

func install(d disk, typed string, n network, stage func(int)) error {
	source, err := liveSource()
	if err != nil {
		return err
	}
	if err = n.validate(); err != nil {
		return err
	}
	if n.Card.Name != "" {
		ok := false
		for _, v := range cards() {
			if v.Name == n.Card.Name && v.MAC == n.Card.MAC && v.Wireless == n.Card.Wireless {
				ok = true
			}
		}
		if !ok || n.Card.Wireless && !wifiStatus(n.Card) {
			return errors.New("所选网卡已变更或 Wi-Fi 已断开")
		}
	}
	fresh, err := disks(source)
	if err != nil {
		return err
	}
	if err = verifySelection(d, typed, fresh); err != nil {
		return err
	}
	stage(1)
	if err = d.partition(); err != nil {
		return err
	}
	stage(2)
	if err = d.populate(n, stage); err != nil {
		return err
	}
	if err = d.check(d.part(3), true); err != nil {
		return err
	}
	if err = command("e2fsck", "-fn", d.part(3)); err != nil {
		return err
	}
	if err = d.check(d.part(2), true); err != nil {
		return err
	}
	if err = command("fsck.fat", "-n", d.part(2)); err != nil {
		return err
	}
	syscall.Sync()
	unlockSourceTray(source)
	return nil
}

// The ISO and its read-only SquashFS are still mounted when the success
// page appears. Allow a normal eject on the original optical drive only.
// PID 1, this program and all assets needed from now on are in RAM.
func unlockSourceTray(source string) {
	const cdromLockDoor = 0x5329 // linux/cdrom.h, argument 0 unlocks
	if !majorMinor.MatchString(source) || read("/sys/dev/block/"+source+"/device/type") != "5" {
		return
	}
	devices, _ := os.ReadDir("/dev")
	for _, d := range devices {
		if !strings.HasPrefix(d.Name(), "sr") || d.Type()&os.ModeDevice == 0 || d.Type()&os.ModeCharDevice != 0 {
			continue
		}
		path := "/dev/" + d.Name()
		var st syscall.Stat_t
		if syscall.Lstat(path, &st) != nil || number(st.Rdev) != source {
			continue
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return
		}
		defer f.Close()
		if syscall.Fstat(int(f.Fd()), &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFBLK && number(st.Rdev) == source {
			_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), cdromLockDoor, 0)
		}
		return
	}
}
