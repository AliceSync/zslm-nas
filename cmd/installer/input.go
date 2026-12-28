//go:build linux && amd64

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

type input struct {
	key                   string
	move, absolute, press bool
	x, y                  int
}

type keyboard struct{ left, right, caps bool }

func (k *keyboard) translate(code uint16, value int32) string {
	switch code {
	case 42:
		k.left = value != 0
		return ""
	case 54:
		k.right = value != 0
		return ""
	case 58:
		if value == 1 {
			k.caps = !k.caps
		}
		return ""
	}
	if value == 0 || value == 2 && code != 14 {
		return ""
	}
	shift := k.left || k.right
	switch code {
	case 1:
		return "escape"
	case 14:
		return "backspace"
	case 15:
		if shift {
			return "reverse"
		}
		return "tab"
	case 28, 96:
		return "enter"
	case 57:
		return " "
	case 103:
		return "up"
	case 105:
		return "left"
	case 106:
		return "right"
	case 108:
		return "down"
	}
	for _, row := range []struct {
		start         uint16
		normal, upper string
	}{
		{2, "1234567890-=", "!@#$%^&*()_+"},
		{16, "qwertyuiop[]", "QWERTYUIOP{}"},
		{30, "asdfghjkl;'`", "ASDFGHJKL:\"~"},
		{43, "\\zxcvbnm,./", "|ZXCVBNM<>?"},
		{71, "789-456+1230.", "789-456+1230."},
	} {
		i := int(code) - int(row.start)
		if i >= 0 && i < len(row.normal) {
			c := row.normal[i]
			if shift != (k.caps && c >= 'a' && c <= 'z') {
				c = row.upper[i]
			}
			return string(c)
		}
	}
	return ""
}

func readEvents(path string, events chan<- input) {
	f, e := os.Open(path)
	if e != nil {
		return
	}
	defer f.Close()
	var key keyboard
	var limits [2][6]int32
	for i := range limits {
		_ = ioctl(f.Fd(), 0x80184540+uintptr(i), unsafe.Pointer(&limits[i][0]))
	}
	var ev struct {
		Sec, Usec  int64
		Type, Code uint16
		Value      int32
	}
	var motion input
	for binary.Read(f, binary.LittleEndian, &ev) == nil {
		switch ev.Type {
		case 0: // SYN_REPORT
			if ev.Code == 0 && (motion.move || motion.press) {
				events <- motion
				if motion.absolute {
					motion.move = false
					motion.press = false
				} else {
					motion = input{}
				}
			}
		case 1: // EV_KEY
			if ev.Code == 272 || ev.Code == 330 {
				motion.press = ev.Value == 1
			} else if s := key.translate(ev.Code, ev.Value); s != "" {
				events <- input{key: s}
			}
		case 2: // EV_REL
			if ev.Code == 0 {
				motion.x += int(ev.Value)
				motion.move = true
			}
			if ev.Code == 1 {
				motion.y += int(ev.Value)
				motion.move = true
			}
		case 3: // EV_ABS, including QEMU's USB tablet
			if ev.Code > 1 {
				continue
			}
			low, high := int(limits[ev.Code][1]), int(limits[ev.Code][2])
			if high <= low {
				continue
			}
			val := (int(ev.Value) - low) * 65535 / (high - low)
			if ev.Code == 0 {
				motion.x = val
			} else {
				motion.y = val
			}
			motion.move, motion.absolute = true, true
		}
	}
}

func inputs() <-chan input {
	events := make(chan input, 256)
	go func() {
		files := map[string]bool{}
		gone := make(chan string)
		tick := time.NewTicker(time.Second)
		for {
			paths, _ := filepath.Glob("/dev/input/event*")
			for _, path := range paths {
				if files[path] || strings.Contains(path, "..") {
					continue
				}
				files[path] = true
				go func() { readEvents(path, events); gone <- path }()
			}
			select {
			case path := <-gone:
				delete(files, path)
				<-tick.C
			case <-tick.C:
			}
		}
	}()
	return events
}
