//go:build linux && amd64

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"os"
	"strings"
)

const (
	width  = 1024
	height = 768
	ink    = 0x102c4b
	soft   = 0x4a6785
	mute   = 0x5e7793
	blue   = 0x1165d6
	sea    = 0x087770
	stroke = 0xd9e5f2
	frost  = 0xeef6ff
	paper  = 0xf8fbff
	white  = 0xffffff
	danger = 0xb82e3e
	warm   = 0xfff1e9
)

type letter struct {
	alpha           *image.Alpha
	advance, dx, dy int
}
type canvas struct {
	*image.RGBA
	font  map[int]map[rune]letter
	coast *image.RGBA
	side  *image.RGBA
}

func newCanvas(dir string) (*canvas, error) {
	data, err := os.ReadFile(dir + "/font.bin")
	if err != nil {
		return nil, err
	}
	bad := errors.New("invalid installer font")
	if !strings.HasPrefix(string(data[:min(len(data), 9)]), "GNASFONT1") {
		return nil, bad
	}
	c := &canvas{RGBA: image.NewRGBA(image.Rect(0, 0, width, height)), font: make(map[int]map[rune]letter)}
	for data = data[9:]; len(data) > 0; {
		if len(data) < 10 {
			return nil, bad
		}
		r := rune(binary.LittleEndian.Uint32(data))
		size, advance := int(data[4]), int(data[5])
		dx, dy := int(int8(data[6])), int(int8(data[7]))
		w, h := int(data[8]), int(data[9])
		if len(data) < 10+w*h {
			return nil, bad
		}
		if c.font[size] == nil {
			c.font[size] = make(map[rune]letter)
		}
		mask := &image.Alpha{Pix: data[10 : 10+w*h], Stride: w, Rect: image.Rect(0, 0, w, h)}
		c.font[size][r] = letter{mask, advance, dx, dy}
		data = data[10+w*h:]
	}
	f, err := os.Open(dir + "/coast.png")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cover, err := png.Decode(f)
	if err != nil {
		return nil, err
	}
	// Use the same original illustration as the web desktop. The two crops
	// keep the subject visible on the welcome page and in the step sidebar.
	c.coast = crop(cover, width, 0.56)
	c.side = crop(cover, 302, 0.92)
	for y := 0; y < height; y++ {
		a := max(0, 130-y*3/4) + max(0, min(230, (y-310)*4/5))
		overlay(c.side, image.Rect(0, y, 302, y+1), 0x08274d, a)
		overlay(c.coast, image.Rect(0, y, width, y+1), 0x092f54, 18)
	}
	return c, nil
}

func crop(in image.Image, w int, align float64) *image.RGBA {
	out := image.NewRGBA(image.Rect(0, 0, w, height))
	scale := float64(in.Bounds().Dy()) / height
	left := int(float64(in.Bounds().Dx()-int(float64(w)*scale)) * align)
	for y := 0; y < height; y++ {
		for x := 0; x < w; x++ {
			out.Set(x, y, in.At(left+int(float64(x)*scale), int(float64(y)*scale)))
		}
	}
	return out
}
func rgb(value int) color.RGBA {
	return color.RGBA{byte(value >> 16), byte(value >> 8), byte(value), 255}
}
func overlay(img *image.RGBA, box image.Rectangle, fill, alpha int) {
	draw.Draw(img, box, image.NewUniform(color.NRGBA{byte(fill >> 16), byte(fill >> 8), byte(fill), byte(alpha)}), image.Point{}, draw.Over)
}
func (c *canvas) box(x, y, w, h, r, fill int) {
	if w <= 0 || h <= 0 {
		return
	}
	r = min(r, min(w, h)/2)
	paint := image.NewUniform(rgb(fill))
	draw.Draw(c.RGBA, image.Rect(x, y+r, x+w, y+h-r), paint, image.Point{}, draw.Src)
	for k := 0; k < r; k++ {
		a := float64(r-k) - 0.5
		left := r - int(math.Round(math.Sqrt(float64(r*r)-a*a)))
		for _, row := range [2]int{y + k, y + h - 1 - k} {
			draw.Draw(c.RGBA, image.Rect(x+left, row, x+w-left, row+1), paint, image.Point{}, draw.Src)
		}
	}
}
func (c *canvas) outline(x, y, w, h, r, bg, line, px int) {
	c.box(x, y, w, h, r, line)
	c.box(x+px, y+px, w-2*px, h-2*px, r-px, bg)
}
func (c *canvas) escaped(s string, size int) string {
	var b strings.Builder
	for _, ch := range s {
		if _, ok := c.font[size][ch]; ok {
			b.WriteRune(ch)
		} else {
			fmt.Fprintf(&b, "\\u%04X", ch)
		}
	}
	return b.String()
}
func (c *canvas) measure(size int, s string) int {
	w := 0
	for _, ch := range s {
		w += c.font[size][ch].advance
	}
	return w
}
func (c *canvas) fit(size int, s string, limit int, tail bool) string {
	s = c.escaped(s, size)
	if c.measure(size, s) <= limit {
		return s
	}
	chars := []rune(s)
	used := c.measure(size, "…")
	for i := range chars {
		idx := i
		if tail {
			idx = len(chars) - 1 - i
		}
		used += c.font[size][chars[idx]].advance
		if used > limit {
			if tail {
				return "…" + string(chars[idx+1:])
			}
			return string(chars[:idx]) + "…"
		}
	}
	return s
}
func (c *canvas) text(x, y, size, fill int, s string) {
	paint := image.NewUniform(rgb(fill))
	for _, ch := range s {
		glyph := c.font[size][ch]
		if glyph.alpha == nil {
			glyph = c.font[size]['?']
		}
		dest := glyph.alpha.Bounds().Add(image.Pt(x+glyph.dx, y+size+glyph.dy))
		draw.DrawMask(c.RGBA, dest, paint, image.Point{}, glyph.alpha, image.Point{}, draw.Over)
		x += glyph.advance
	}
}
func (c *canvas) centered(x, y, w, h, size, fill int, s string) {
	c.text(x+(w-c.measure(size, s))/2, y+(h-size)/2-1, size, fill, s)
}
func (c *canvas) logo(x, y int, light bool) {
	fg, bg := blue, white
	if light {
		fg, bg = white, blue
	}
	c.box(x, y, 38, 38, 13, fg)
	c.box(x+7, y+13, 24, 4, 2, bg)
	c.box(x+7, y+21, 24, 4, 2, bg)
	c.box(x+23, y+10, 8, 8, 4, 0xff9854)
	c.text(x+50, y+3, 26, fg, "Go NAS")
}
