//go:build linux && amd64

// Command installer is the local, framebuffer-only 作死Nas installation UI.
// It accepts no target disk arguments. Preview renders fixtures without I/O
// to block devices, network adapters or the real framebuffer.
package main

import (
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
)

func preview(dir string) error {
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	c, err := newCanvas(filepath.Dir(bin))
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	lan := nic{"enp2s0", "02:00:00:12:34:56", false, true}
	radio := nic{"wlp3s0", "02:00:00:12:34:57", true, false}
	a := &app{canvas: c, preview: true, interfaces: []nic{lan, radio},
		names: []string{"Blue Coast", "Studio 5G", "海边的家"}}
	a.drives = []disk{
		{block: block{Name: "nvme0n1", Size: 256 << 30, Serial: "NAS-0001", Tran: "nvme", Model: "NVMe SSD"}},
		{block: block{Name: "sda", Size: 4 << 40, Serial: "NAS-0002", Tran: "sata", Model: "Data HDD", FSType: "linux_raid_member", Label: "archive"}, Blocked: poolMember},
		{block: block{Name: "sdb", Size: 32 << 30, Model: "USB Flash Drive", Tran: "usb"}, Blocked: "安装介质"},
	}
	a.picked = a.drives[0]
	for i, name := range []string{"welcome", "network", "wifi", "ipv4", "disk", "confirm", "progress", "finish", "failure", "member"} {
		a.show(page(i), "next")
		a.profile = network{Card: lan}
		switch a.page {
		case wifi:
			a.profile = network{Card: radio, SSID: a.names[0]}
			a.focus = "password"
		case addressing:
			a.profile.Static = true
			a.focus = "address"
		case confirm:
			a.focus = "typed"
		case memberWarning:
			a.picked = a.drives[1]
			a.focus = "back"
		case writing:
			a.stage = 2
		case failure:
			a.message = "磁盘已变更或正在使用，请重新检查"
			a.stage = 0
		}
		a.render()
		f, e := os.OpenFile(filepath.Join(dir, name+".png"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if e != nil {
			return e
		}
		err = png.Encode(f, a.RGBA)
		e = f.Close()
		if err != nil {
			return err
		}
		if e != nil {
			return e
		}
	}
	return nil
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--preview" {
		if err := preview(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	if err := interactive(); err != nil {
		if errors.Is(err, errRestart) {
			os.Exit(42)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// PID 1 handles the actual reboot after the framebuffer has been closed.
var errRestart = errors.New("reboot installed system")

func interactive() error {
	src, err := liveSource()
	if err != nil {
		return err
	}
	c, err := newCanvas(live)
	if err != nil {
		return err
	}
	d, err := openDisplay()
	if err != nil {
		return err
	}
	defer d.close()
	a := &app{canvas: c, source: src, notify: make(chan func(), 16)}
	a.show(welcome, "next")
	events := inputs()
	for !a.done {
		a.render()
		d.draw(c, true)
	wait:
		for {
			select {
			case e := <-events:
				if e.move {
					d.move(c, e)
				}
				if e.press && d.hasCursor {
					a.pointer(d.cursor.X, d.cursor.Y)
					break wait
				}
				if e.key != "" {
					a.key(e.key)
					break wait
				}
			case apply := <-a.notify:
				apply()
				break wait
			}
		}
	}
	if a.reboot && a.page == success {
		return errRestart
	}
	return nil
}
