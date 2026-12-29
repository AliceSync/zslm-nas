// Package otpqr renders only the short, local TOTP provisioning URIs used
// during enrollment. No image URL, persistent file or remote encoder is used.
package otpqr

import (
	"fmt"
	"math/bits"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/secure"
)

// Both names and issuers use URI-safe characters. TOTP defaults to SHA-1,
// six digits and 30 seconds. A missing symbol leaves manual entry available.
func NAS(label, secret string) string {
	user, tag, tagged := strings.Cut(label, "@")
	if !plain(user) || len(user) > 31 || tagged && !secure.Hex(strings.ToLower(tag), 4) {
		return ""
	}
	return render("ZSLM-NAS", label, secret)
}

func Server(host, secret string) string {
	// The administrator's name isn't chosen yet during first enrollment.
	// Use a short device label even with a long domain or IPv6 literal.
	if len(host) > 26 || !plain(host) {
		host = secure.Digest(host)[:10]
	}
	return render("ZSLM-Server", "admin@"+host, secret)
}

func plain(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func render(issuer, label, secret string) string {
	if !secure.ValidSecret(secret) {
		return ""
	}
	payload := "otpauth://totp/" + issuer + ":" + label + "?secret=" + secret + "&issuer=" + issuer
	if len(payload) > dataBytes-2 {
		return ""
	}
	return symbol(payload).path()
}

// QR Model 2, version 7, level M, one byte-mode segment. All four
// Reed-Solomon blocks are equal-sized. There are no remainder bits.
const (
	width     = 45
	blocks    = 4
	body      = 31
	checks    = 18
	dataBytes = blocks * body
	total     = blocks * (body + checks)
)

func multiply(a, b byte) byte {
	var result byte
	for ; b != 0; b >>= 1 {
		if b&1 != 0 {
			result ^= a
		}
		top := a & 128
		a <<= 1
		if top != 0 {
			a ^= 0x1d
		}
	}
	return result
}

func words(s string) [total]byte {
	var data [dataBytes]byte
	data[0] = 0x40 | byte(len(s)>>4)
	data[1] = byte(len(s) << 4)
	for i := 0; i < len(s); i++ {
		data[i+1] |= s[i] >> 4
		data[i+2] = s[i] << 4
	}
	// Four zero terminator bits finish the last byte.
	for i, pad := len(s)+2, byte(0xec); i < len(data); i++ {
		data[i] = pad
		pad ^= 0xec ^ 0x11
	}
	poly := [checks + 1]byte{1}
	root := byte(1)
	for i := 1; i <= checks; i++ {
		for j := i; j > 0; j-- {
			poly[j] ^= multiply(poly[j-1], root)
		}
		root = multiply(root, 2)
	}
	var out [total]byte
	for i := range blocks {
		var parity [checks]byte
		for j, v := range data[i*body : (i+1)*body] {
			out[j*blocks+i] = v
			lead := parity[0] ^ v
			copy(parity[:], parity[1:])
			parity[checks-1] = 0
			for k := range parity {
				parity[k] ^= multiply(poly[k+1], lead)
			}
		}
		for j, v := range parity {
			out[dataBytes+j*blocks+i] = v
		}
	}
	return out
}

type grid [width][width]bool
type pattern struct{ dark, fixed grid }

func (p *pattern) mark(x, y int, dark bool) {
	p.dark[y][x], p.fixed[y][x] = dark, true
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// Fixed patterns and BCH fields, with coordinates measured from the top left.
func (p *pattern) layout() {
	for i := range width {
		p.mark(i, 6, i%2 == 0)
		p.mark(6, i, i%2 == 0)
	}
	for _, centre := range [][2]int{{3, 3}, {width - 4, 3}, {3, width - 4}} {
		cx, cy := centre[0], centre[1]
		for y := max(0, cy-4); y <= min(width-1, cy+4); y++ {
			for x := max(0, cx-4); x <= min(width-1, cx+4); x++ {
				r := max(abs(x-cx), abs(y-cy))
				p.mark(x, y, r <= 1 || r == 3)
			}
		}
	}
	for _, centre := range [][2]int{{22, 6}, {6, 22}, {22, 22}, {38, 22}, {22, 38}, {38, 38}} {
		for y := -2; y <= 2; y++ {
			for x := -2; x <= 2; x++ {
				p.mark(centre[0]+x, centre[1]+y, max(abs(x), abs(y)) != 1)
			}
		}
	}
	version := bch(7, 0x1f25)
	for i := range 18 {
		x, y := width-11+i%3, i/3
		dark := version&(1<<i) != 0
		p.mark(x, y, dark)
		p.mark(y, x, dark)
	}
	p.format(0)
}
func bch(v, poly int) int {
	n := bits.Len(uint(poly))
	head := v << (n - 1)
	tail := head
	for i := bits.Len(uint(tail)); i >= n; i = bits.Len(uint(tail)) {
		tail ^= poly << (i - n)
	}
	return head | tail
}
func (p *pattern) format(mask int) {
	value := bch(mask, 0x537) ^ 0x5412 // Level M is encoded by 00.
	for i := range 15 {
		dark := value&(1<<i) != 0
		switch {
		case i < 6:
			p.mark(8, i, dark)
		case i <= 7:
			p.mark(8, i+1, dark)
		case i == 8:
			p.mark(7, 8, dark)
		default:
			p.mark(14-i, 8, dark)
		}
		if i < 8 {
			p.mark(width-1-i, 8, dark)
		} else {
			p.mark(8, width-15+i, dark)
		}
	}
	p.mark(8, width-8, true)
}

func invert(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	default:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
}
func symbol(s string) grid {
	var base pattern
	base.layout()
	input := words(s)
	idx := 0
	up := true
	for col := width - 1; col > 0; col -= 2 {
		if col == 6 {
			col--
		}
		for row := range width {
			y := row
			if up {
				y = width - 1 - row
			}
			for x := col; x >= col-1; x-- {
				if !base.fixed[y][x] {
					base.dark[y][x] = input[idx/8]&(128>>(idx%8)) != 0
					idx++
				}
			}
		}
		up = !up
	}
	var best grid
	low := int(^uint(0) >> 1)
	for mask := range 8 {
		m := base
		m.format(mask)
		for y := range width {
			for x := range width {
				if !m.fixed[y][x] && invert(mask, x, y) {
					m.dark[y][x] = !m.dark[y][x]
				}
			}
		}
		if cost := m.dark.score(); cost < low {
			low, best = cost, m.dark
		}
	}
	return best
}

// Penalize runs, 2x2 regions, finder-like stripes and color imbalance.
func (g *grid) score() int {
	dark, cost := 0, 0
	for i := range width {
		for j := range width {
			c := g[i][j]
			if c {
				dark++
			}
			if i > 0 && j > 0 && g[i-1][j] == c && g[i][j-1] == c && g[i-1][j-1] == c {
				cost += 3
			}
		}
		for axis := range 2 {
			last, run, stripe := false, 0, 0
			for j := 0; j < width+4; j++ {
				c := false
				if j < width {
					if axis == 0 {
						c = g[i][j]
					} else {
						c = g[j][i]
					}
					if c == last {
						run++
					} else {
						last, run = c, 1
					}
					if run == 5 {
						cost += 3
					} else if run > 5 {
						cost++
					}
				}
				stripe = (stripe << 1) & 0x7ff
				if c {
					stripe++
				}
				if stripe == 0x05d || stripe == 0x5d0 {
					cost += 40
				}
			}
		}
	}
	const size = width * width
	return cost + abs(20*dark-10*size)/size*10
}

// Return only the path attribute, never markup. The SVG viewBox is 53x53
// including the four-module quiet zone. No input text enters the attribute.
func (g grid) path() string {
	var b strings.Builder
	for y, row := range g {
		for x := 0; x < width; {
			if !row[x] {
				x++
				continue
			}
			start := x
			for x < width && row[x] {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+4, y+4, x-start, x-start)
		}
	}
	return b.String()
}
