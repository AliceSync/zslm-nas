package main

import (
	"image"
	"image/color"
	"testing"
)

func TestReferenceAndUnselectedDrive(t *testing.T) {
	ref := image.NewRGBA(image.Rect(0, 0, 1024, 768))
	frame := image.NewRGBA(image.Rect(0, 0, 1280, 768))
	area := image.Rect(335, 87, 660, 144)
	if !matches(frame, ref, area) || focused(frame) {
		t.Fatal("empty framebuffer state")
	}
	blue := color.RGBA{17, 101, 214, 255}
	for _, x := range []int{415, 512, 845} {
		frame.Set(128+x, 208, blue)
	}
	frame.Set(128+379, 245, color.White)
	if !focused(frame) {
		t.Fatal("letterbox focus mismatch")
	}
	frame.Set(128+379, 245, blue)
	if focused(frame) {
		t.Fatal("selected target treated as blank")
	}
	for y := area.Min.Y; y < area.Max.Y; y++ {
		for x := area.Min.X; x < area.Max.X; x++ {
			ref.Set(x, y, color.White)
		}
	}
	if matches(frame, ref, area) || matches(image.NewRGBA(image.Rect(0, 0, 100, 80)), ref, area) {
		t.Fatal("accepted unrelated or small frame")
	}
}

func TestFirstConsole(t *testing.T) {
	frame := load("../../../docs/images/console-login.png")
	if check(frame, "", "console") != "ready" {
		t.Fatal("missed the real first setup console")
	}
	// The logo can be present even if Web identity is unavailable.
	crop := frame.(interface {
		SubImage(image.Rectangle) image.Image
	}).SubImage(image.Rect(0, 0, 640, 320))
	copy := image.NewRGBA(crop.Bounds())
	for y := 0; y < crop.Bounds().Dy(); y++ {
		for x := 0; x < crop.Bounds().Dx(); x++ {
			copy.Set(x, y, crop.At(x, y))
		}
	}
	if !firstConsole(copy) {
		t.Fatal("cropped first setup console")
	}
	for x := 0; x < 640; x++ {
		for y := 272; y < 288; y++ {
			copy.Set(x, y, color.Black)
		}
	}
	if firstConsole(copy) {
		t.Fatal("missing fingerprint accepted")
	}
}
