//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"image"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// Offsets and ioctl numbers are the Linux amd64 fbdev ABI. Only packed
// truecolor framebuffers are accepted. No X server or display manager.
type field struct{ offset, length, msb uint32 }
type fbVar struct {
	x, y, virtualX, virtualY, offX, offY, bpp, gray uint32
	red, green, blue, alpha                         field
	rest                                            [80]byte
}
type fbFix struct {
	id                      [16]byte
	start                   uint64
	size, mode, aux, visual uint32
	pan                     [3]uint16
	pitch                   uint32
	rest                    [32]byte
}

type display struct {
	tty           *os.File
	memory        []byte
	mode          fbVar
	stride, bytes int
	frame         image.Rectangle
	pixels        []int
	lut           [3][256]uint32
	cursor        image.Point
	hasCursor     bool
}

func consoleMode(fd, op, arg uintptr) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, op, arg)
	if errno != 0 {
		return errno
	}
	return nil
}

func openDisplay() (*display, error) {
	var fd *os.File
	var err error
	for range 25 {
		fd, err = os.OpenFile("/dev/fb0", os.O_RDWR, 0)
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	defer fd.Close()
	var v fbVar
	var f fbFix
	if ioctl(fd.Fd(), 0x4600, unsafe.Pointer(&v)) != nil || ioctl(fd.Fd(), 0x4602, unsafe.Pointer(&f)) != nil {
		return nil, errors.New("cannot query framebuffer")
	}
	if v.x < 640 || v.y < 480 || v.x > 8192 || v.y > 8192 ||
		(v.bpp != 16 && v.bpp != 24 && v.bpp != 32) || v.gray != 0 || f.mode != 0 || f.visual != 2 ||
		int(f.pitch) < (int(v.offX)+int(v.x))*int(v.bpp/8) ||
		int(f.size) < (int(v.offY)+int(v.y))*int(f.pitch) || f.size > 512<<20 {
		return nil, fmt.Errorf("unsupported framebuffer %dx%d %d bpp", v.x, v.y, v.bpp)
	}
	d := &display{mode: v, stride: int(f.pitch), bytes: int(v.bpp / 8)}
	for i, b := range []field{v.red, v.green, v.blue} {
		if b.length == 0 || b.length > 10 || b.offset+b.length > v.bpp || b.msb != 0 {
			return nil, errors.New("unsupported color mode")
		}
		for j := range 256 {
			d.lut[i][j] = uint32(j) * ((1 << b.length) - 1) / 255 << b.offset
		}
	}
	tty, err := os.OpenFile("/dev/tty0", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	d.tty = tty
	// Stop typed secrets being echoed or queued on a text console.
	if consoleMode(tty.Fd(), 0x4b45, 4) != nil || consoleMode(tty.Fd(), 0x4b3a, 1) != nil {
		d.close()
		return nil, errors.New("cannot secure console input")
	}
	d.memory, err = syscall.Mmap(int(fd.Fd()), 0, int(f.size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		d.close()
		return nil, err
	}
	w, h := int(v.x), int(v.y)
	dw, dh := min(w, h*width/height), min(h, w*height/width)
	x, y := (w-dw)/2, (h-dh)/2
	d.frame = image.Rect(x, y, x+dw, y+dh)
	d.pixels = make([]int, dw)
	for i := range dw {
		d.pixels[i] = i * width / dw * 4
	}
	for i := range h {
		start := (int(v.offY)+i)*d.stride + int(v.offX)*d.bytes
		clear(d.memory[start : start+w*d.bytes])
	}
	return d, nil
}

func (d *display) close() {
	if d.memory != nil {
		syscall.Munmap(d.memory)
	}
	consoleMode(d.tty.Fd(), 0x4b3a, 0)
	consoleMode(d.tty.Fd(), 0x4b45, 3)
	d.tty.Close()
}

func (d *display) paint(img *image.RGBA, rect image.Rectangle) {
	r := d.frame
	left := rect.Min.X * r.Dx() / width
	right := (rect.Max.X*r.Dx() + width - 1) / width
	top := rect.Min.Y * r.Dy() / height
	bottom := (rect.Max.Y*r.Dy() + height - 1) / height
	for y := top; y < bottom; y++ {
		src := img.Pix[y*height/r.Dy()*img.Stride:]
		dest := (int(d.mode.offY)+r.Min.Y+y)*d.stride + (int(d.mode.offX)+r.Min.X+left)*d.bytes
		for _, p := range d.pixels[left:right] {
			val := d.lut[0][src[p]] | d.lut[1][src[p+1]] | d.lut[2][src[p+2]]
			d.memory[dest] = byte(val)
			d.memory[dest+1] = byte(val >> 8)
			if d.bytes >= 3 {
				d.memory[dest+2] = byte(val >> 16)
			}
			if d.bytes == 4 {
				d.memory[dest+3] = byte(val >> 24)
			}
			dest += d.bytes
		}
	}
}

func (d *display) draw(c *canvas, full bool) {
	if full {
		d.paint(c.RGBA, c.Bounds())
	}
	if !d.hasCursor {
		return
	}
	x, y := d.cursor.X, d.cursor.Y
	r := image.Rect(x, y, x+20, y+27).Intersect(c.Bounds())
	// Retain the small area beneath the pointer for software cursor motion.
	var save [20 * 27 * 4]byte
	for row := 0; row < r.Dy(); row++ {
		p := (row+y)*c.Stride + 4*x
		copy(save[row*80:], c.Pix[p:p+4*r.Dx()])
	}
	for i, s := range []string{
		"#", "##", "#.#", "#..#", "#...#", "#....#", "#.....#", "#......#", "#.......#", "#........#",
		"#.........#", "#..........#", "#...........#", "#............#", "#.............#",
		"#..............#", "#.........#######", "#......#..#", "#.....##..#", "#....#..#..#", "#...#...#..#", "#..#.....#..#", "#.#......#..#", "##........##",
	} {
		for j, p := range s {
			if p == '#' {
				c.SetRGBA(x+j, y+i, rgb(ink))
			} else if j < 7 || i < 17 || j > 7 && j < i-9 {
				c.SetRGBA(x+j, y+i, rgb(white))
			}
		}
	}
	d.paint(c.RGBA, r)
	for row := 0; row < r.Dy(); row++ {
		p := (row+y)*c.Stride + 4*x
		copy(c.Pix[p:p+4*r.Dx()], save[row*80:])
	}
}

func (d *display) move(c *canvas, e input) {
	if d.hasCursor {
		x, y := d.cursor.X, d.cursor.Y
		d.paint(c.RGBA, image.Rect(x, y, x+20, y+27).Intersect(c.Bounds()))
	} else {
		d.cursor = image.Pt(width/2, height/2)
	}
	d.hasCursor = true
	if e.absolute {
		d.cursor.X = (int(d.mode.x)*e.x/65535 - d.frame.Min.X) * width / d.frame.Dx()
		d.cursor.Y = (int(d.mode.y)*e.y/65535 - d.frame.Min.Y) * height / d.frame.Dy()
	} else {
		d.cursor = d.cursor.Add(image.Pt(e.x, e.y))
	}
	d.cursor.X = max(0, min(width-1, d.cursor.X))
	d.cursor.Y = max(0, min(height-1, d.cursor.Y))
	d.draw(c, false)
}
