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
