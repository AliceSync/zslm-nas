// Command framecheck compares a local QMP PNG to a preview from this release.
// It has no QEMU access. All VM actions and disk guards live in smoke-iso.py.
package main

import (
	"fmt"
	"image"
	"image/png"
	"io"
	"log"
	"os"
	"path/filepath"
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

func check(frame image.Image, dir, stage string) string {
	title := image.Rect(335, 87, 660, 144)
	switch stage {
	case "welcome":
		title = image.Rect(90, 175, 460, 252)
	case "network", "disk", "confirm", "finish":
	default:
		log.Fatal("invalid stage")
	}
	ref := load(filepath.Join(dir, stage+".png"))
	if !matches(frame, ref, title) {
		if stage == "finish" && matches(frame, load(filepath.Join(dir, "failure.png")), title) {
			return "failure"
		}
		return "wait"
	}
	if (stage == "network" || stage == "disk") && !matches(frame, ref, image.Rect(345, 600, 655, 638)) {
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
