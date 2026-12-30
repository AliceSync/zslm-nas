package loginguard

import (
	"bytes"
	"crypto/rand"
	"image"
	"image/color"
	"image/png"
	"math"
	mrand "math/rand/v2"
	"strconv"
)

// These tiny bitmap glyphs keep the challenge renderer offline. Random
// layout/noise uses a separate generator from answer and token selection.
var glyphs = map[byte][7]byte{
	'0': {14, 17, 19, 21, 25, 17, 14}, '1': {4, 12, 4, 4, 4, 4, 14}, '2': {14, 17, 1, 6, 8, 16, 31},
	'3': {30, 1, 1, 14, 1, 1, 30}, '4': {2, 6, 10, 18, 31, 2, 2}, '5': {31, 16, 16, 30, 1, 1, 30},
	'6': {6, 8, 16, 30, 17, 17, 14}, '7': {31, 1, 2, 4, 8, 8, 8}, '8': {14, 17, 17, 14, 17, 17, 14},
	'9': {14, 17, 17, 15, 1, 2, 12}, '+': {0, 4, 4, 31, 4, 4, 0}, '-': {0, 0, 0, 31, 0, 0, 0},
	'*': {0, 17, 10, 4, 10, 17, 0}, '=': {0, 0, 31, 0, 31, 0, 0}, '?': {14, 17, 1, 6, 4, 0, 4},
}
var ink = []color.RGBA{{24, 72, 137, 255}, {11, 109, 115, 255}, {53, 70, 163, 255}, {150, 61, 114, 255}, {127, 68, 25, 255}}

type canvas struct {
	*image.RGBA
	rand *mrand.Rand
}

func background() canvas {
	var seed [32]byte
	rand.Read(seed[:])
	c := canvas{image.NewRGBA(image.Rect(0, 0, Width, Height)), mrand.New(mrand.NewChaCha8(seed))}
	for y := range Height {
		for x := range Width {
			v := uint8(y/8 + x/24)
			c.SetRGBA(x, y, color.RGBA{216 + v, 236 + v/2, 254 - v/2, 255})
		}
	}
	for i := range 6 {
		phase := c.rand.Float64() * 6
		for x := range Width {
			y := int(math.Sin(float64(x)/33+phase)*11) + i*18 + 4
			c.SetRGBA(x, y, color.RGBA{168, 205, 232, 255})
		}
	}
	for range 260 {
		c.SetRGBA(c.rand.IntN(Width), c.rand.IntN(Height), color.RGBA{124, 171, 205, 255})
	}
	return c
}
func (c canvas) label(text string) {
	scale, advance := 6, 43
	if len(text) > 6 {
		scale, advance = 5, 36
	}
	left := (Width - len(text)*advance) / 2
	for i := range len(text) {
		dx, dy := left+i*advance+5+c.rand.IntN(6), (Height-7*scale)/2+c.rand.IntN(15)-7
		tone := ink[c.rand.IntN(len(ink))]
		phase := c.rand.Float64() * 6
		for y := range 7 * scale {
			shift := int(3 * math.Sin(float64(y)/10+phase))
			for x := range 5 * scale {
				if glyphs[text[i]][y/scale]&(16>>(x/scale)) != 0 {
					c.SetRGBA(x+dx+shift, y+dy, tone)
				}
			}
		}
	}
}
func (c canvas) shape(kind, cx, cy int, tone color.RGBA) {
	for x := -21; x <= 21; x++ {
		for y := -21; y <= 21; y++ {
			r2 := x*x + y*y
			ok := false
			switch kind {
			case 0:
				ok = r2 <= 16*16
			case 1:
				ok = abs(x)+abs(y) <= 20
			case 2:
				ok = abs(x) <= 14 && abs(y) <= 14
			case 3:
				ok = y <= 15 && abs(x)*2 <= y+19
			case 4:
				ok = abs(x) <= 5 && abs(y) <= 18 || abs(y) <= 5 && abs(x) <= 18
			}
			if ok {
				c.SetRGBA(cx+x, cy+y, tone)
			}
		}
	}
}
func (q *question) draw() ([]byte, string, error) {
	c := background()
	var prompt string
	switch q.kind {
	case "slider":
		prompt = "拖动滑块，让竖线对准圆心"
		q.x = 54 + choose(232)
		for x := -22; x <= 22; x++ {
			for y := -22; y <= 22; y++ {
				d := x*x + y*y
				if d <= 20*20 && d >= 16*16 || d < 4*4 {
					c.SetRGBA(q.x+x, Height/2+y, ink[0])
				}
			}
		}
	case "click":
		names := []string{"圆形", "菱形", "正方形", "三角形", "十字形"}
		target := choose(len(names))
		prompt = "点击图中的" + names[target]
		for i, n := range c.rand.Perm(len(names)) {
			x, y := 32+i*64+c.rand.IntN(13)-6, 26+c.rand.IntN(52)
			if n == target {
				q.x = x
				q.y = y
			}
			c.shape(n, x, y, ink[c.rand.IntN(len(ink))])
		}
	case "recognize":
		prompt = "输入图中的 5 位数字"
		for range 5 {
			q.answer += strconv.Itoa(choose(10))
		}
		c.label(q.answer)
	case "math":
		prompt = "输入算式的结果"
		a, b := 11+choose(78), 1+choose(9)
		op := "+"
		n := a + b
		switch choose(3) {
		case 1:
			op = "-"
			n = a - b
		case 2:
			a = 2 + choose(8)
			op = "*"
			n = a * b
		}
		q.answer = strconv.Itoa(n)
		c.label(strconv.Itoa(a) + op + strconv.Itoa(b) + "=?")
	}
	var b bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	err := enc.Encode(&b, c)
	return b.Bytes(), prompt, err
}
