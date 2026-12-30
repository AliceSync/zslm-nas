// Command framecheck inspects QMP or Web VNC PNGs. It has no QEMU access.
// VM actions and disk guards live in the isolated test harnesses.
package main

import (
	"fmt"
	"image"
	"image/png"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
)

func load(file string) image.Image {
	f, err := os.Open(file)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	cfg, err := png.DecodeConfig(io.LimitReader(f, 8192))
	if err != nil || cfg.Width > 4096 || cfg.Height > 3072 {
		log.Fatal("invalid framebuffer PNG")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		log.Fatal(err)
	}
	img, err := png.Decode(io.LimitReader(f, 48<<20))
	if err != nil {
		log.Fatal(err)
	}
	return img
}

type rgb [3]int

func sample(img image.Image, x, y int) rgb {
	r, g, b, _ := img.At(x, y).RGBA()
	return rgb{int(r >> 8), int(g >> 8), int(b >> 8)}
}
func screen(frame image.Image) image.Rectangle {
	w, h := frame.Bounds().Dx(), frame.Bounds().Dy()
	dw, dh := min(w, h*1024/768), min(h, w*768/1024)
	return image.Rect(0, 0, dw, dh).Add(image.Pt((w-dw)/2, (h-dh)/2))
}
func matches(frame, ref image.Image, area image.Rectangle) bool {
	box := screen(frame)
	w, h := box.Dx(), box.Dy()
	if w < 640 || h < 480 || ref.Bounds() != image.Rect(0, 0, 1024, 768) {
		return false
	}
	seen, diff := 0, 0
	for y := area.Min.Y * h / 768; y < area.Max.Y*h/768; y += 3 {
		for x := area.Min.X * w / 1024; x < area.Max.X*w/1024; x += 3 {
			a := sample(frame, box.Min.X+x, box.Min.Y+y)
			b := sample(ref, x*1024/w, y*768/h)
			for k := range a {
				diff += max(a[k]-b[k], b[k]-a[k])
			}
			seen++
		}
	}
	return seen > 0 && diff < 12*seen
}

// Require focus on a real, currently unselected target, not just the title.
func focused(frame image.Image) bool {
	b := screen(frame)
	at := func(x, y int) rgb { return sample(frame, b.Min.X+(x*b.Dx()+1023)/1024, b.Min.Y+(y*b.Dy()+767)/768) }
	for _, x := range []int{415, 512, 845} {
		if at(x, 208) != (rgb{17, 101, 214}) {
			return false
		}
	}
	return at(379, 245) == (rgb{255, 255, 255})
}

// Linux VGA and framebuffer consoles use monospace cells. Check occupancy,
// including spaces, without storing a reference fingerprint or using OCR.
func firstConsole(img image.Image) bool {
	b := img.Bounds()
	if b.Min != (image.Point{}) || b.Dx() < 640 || b.Dy() < 320 {
		return false
	}
	for _, cw := range []int{8, 9} {
		const ch = 16
		matchesLine := func(row int, line string) bool {
			if (row+1)*ch > b.Dy() || (len(line)+1)*cw > b.Dx() {
				return false
			}
			for i, c := range line + " " {
				ink := false
				for y := row * ch; y < (row+1)*ch && !ink; y++ {
					for x := i * cw; x < (i+1)*cw; x++ {
						if p := sample(img, x, y); p[0] > 120 && p[1] > 120 && p[2] > 120 {
							ink = true
							break
						}
					}
				}
				if ink != (c != ' ') {
					return false
				}
			}
			return true
		}
		for start := 0; start+15 < b.Dy()/ch; start++ {
			if !matchesLine(start, "   #######   ######  ##       ##     ##") ||
				!matchesLine(start+1, "       ##   ##       ##       ###   ###") ||
				!matchesLine(start+2, "      ##     #####   ##       ## # # ##") ||
				!matchesLine(start+3, "     ##          ##  ##       ##  #  ##") ||
				!matchesLine(start+4, "   #######  ######   #######  ##     ##") {
				continue
			}
			for row := start + 10; row <= start+16; row++ {
				if matchesLine(row, "   HTTPS certificate SHA-256") &&
					matchesLine(row+1, "   "+strings.Repeat("F", 64)) &&
					matchesLine(row+3, "   First setup: create the administrator on a trusted network now.") {
					return true
				}
			}
		}
	}
	return false
}

func check(frame image.Image, dir, stage string) string {
	if stage == "console" {
		if firstConsole(frame) {
			return "ready"
		}
		return "wait"
	}
	title := image.Rect(335, 87, 660, 144)
	switch stage {
	case "welcome":
		title = image.Rect(90, 175, 460, 252)
	case "network", "disk", "confirm", "finish", "member", "protected":
	default:
		log.Fatal("invalid stage")
	}
	name := stage
	if stage == "protected" {
		name = "disk"
	}
	ref := load(filepath.Join(dir, name+".png"))
	if !matches(frame, ref, title) {
		if stage == "finish" && matches(frame, load(filepath.Join(dir, "failure.png")), title) {
			return "failure"
		}
		return "wait"
	}
	if (stage == "network" || name == "disk") && !matches(frame, ref, image.Rect(345, 600, 655, 638)) {
		return "wait"
	}
	if stage == "protected" {
		b := screen(frame)
		at := func(x, y int) rgb { return sample(frame, b.Min.X+(x*b.Dx()+1023)/1024, b.Min.Y+(y*b.Dy()+767)/768) }
		// Only accept a disabled disk row and keyboard focus on the
		// explicit opt-in button. The classification is checked via blkid.
		if at(396, 233) != (rgb{240, 243, 247}) || at(555, 545) != (rgb{121, 182, 250}) {
			return "wait"
		}
	}
	if stage == "member" && !matches(frame, ref, image.Rect(355, 380, 968, 546)) {
		return "wait"
	}
	if stage == "disk" && !focused(frame) {
		return "wait"
	}
	return "ready"
}
func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: framecheck FRAME.png REFERENCE_DIR STAGE")
	}
	fmt.Println(check(load(os.Args[1]), os.Args[2], os.Args[3]))
}
