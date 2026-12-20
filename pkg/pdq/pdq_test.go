package pdq

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"math"
	"testing"
)

func TestBasis(t *testing.T) {
	// Check the table and its reflections against the reference formula.
	scale := float64(float32(math.Sqrt(2.0 / 64)))
	for i, row := range basis {
		for j, got := range row {
			angle := (math.Pi / 128) * float64(i+1) * float64(2*j+1)
			want := float32(scale * math.Cos(angle))
			if got != want {
				t.Fatalf("basis[%d][%d] = %g, want %g", i, j, got, want)
			}
		}
	}
}

func synthetic(w, h, shift int, base byte) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.SetNRGBA(x, y, color.NRGBA{
				R: base + (byte(3*x+5*y) >> shift),
				G: base + (byte(x*y+7*y) >> shift),
				B: base + (byte(x^(11*y)) >> shift),
				A: 255,
			})
		}
	}
	return img
}

// See README.md for the pinned C++ reference command and output.
func TestReferenceVectors(t *testing.T) {
	for _, tc := range []struct {
		w, h, shift int
		base        byte
		quality     int
		hex         string
	}{
		{160, 160, 8, 0, 0, "0000000000000000000000000000000000000000000000000000000000000000"},
		{160, 160, 8, 127, 0, "0000113400002c4b8200554b113400002c4b554b1134cc5313a01134585e1134"},
		{263, 513, 3, 0, 41, "8faf7514eaaf5514902b7554aaaf751488af5554aaaf5554a03b7511aaaf7510"},
		{381, 211, 0, 0, 100, "aae8ff4890cafb4892e89f4895e8df04ba40d0f9fa41d0c9be43d0edda4cd0ec"},
		{4096, 160, 4, 0, 7, "aaaa55555555aaaaffffaaaa00000000aaaa2aaaaaaaffffaaaaeaaaaaaaaaaa"},
		{512, 383, 3, 0, 38, "af3a7a2a7332f322323a3722f332332a33323722333a33323332773f732a7722"},
	} {
		t.Run(fmt.Sprintf("%dx%d-%d-%d", tc.w, tc.h, tc.shift, tc.base), func(t *testing.T) {
			t.Parallel()
			digest, quality, err := Hash(synthetic(tc.w, tc.h, tc.shift, tc.base))
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(digest[:]); got != tc.hex || quality != tc.quality {
				t.Fatalf("got %s,%d, want %s,%d", got, quality, tc.hex, tc.quality)
			}
		})
	}
}

func TestHashSubImage(t *testing.T) {
	src := synthetic(299, 225, 3, 0)
	outer := image.NewNRGBA(image.Rect(-20, -30, 304, 241))
	view := outer.SubImage(src.Rect.Add(image.Pt(-5, 11))).(*image.NRGBA)
	draw.Draw(view, view.Rect, src, src.Rect.Min, draw.Src)
	before := bytes.Clone(outer.Pix)

	want, wantQuality, err := Hash(src)
	if err != nil {
		t.Fatal(err)
	}
	got, quality, err := Hash(view)
	if err != nil {
		t.Fatal(err)
	}
	if got != want || quality != wantQuality {
		t.Fatal("nonzero origin or row padding changed the result")
	}
	if !bytes.Equal(outer.Pix, before) {
		t.Fatal("Hash modified the input")
	}
}

func TestHashRejectsInvalidInput(t *testing.T) {
	valid := synthetic(160, 160, 0, 0)
	short, overlap, overflow := *valid, *valid, *valid
	short.Pix = short.Pix[:len(short.Pix)-1]
	overlap.Stride--
	overflow.Stride = math.MaxInt
	translucent := synthetic(513, 160, 0, 0)
	translucent.Pix[len(translucent.Pix)-1] = 254 // Outside the resized sample grid.

	for name, img := range map[string]*image.NRGBA{
		"nil":         nil,
		"empty":       {},
		"too narrow":  synthetic(159, 160, 0, 0),
		"too short":   synthetic(160, 159, 0, 0),
		"too wide":    synthetic(4097, 160, 0, 0),
		"too tall":    synthetic(160, 4097, 0, 0),
		"truncated":   &short,
		"overlap":     &overlap,
		"overflow":    &overflow,
		"translucent": translucent,
	} {
		t.Run(name, func(t *testing.T) {
			digest, quality, err := Hash(img)
			if err == nil || digest != [32]byte{} || quality != 0 {
				t.Fatalf("got %x,%d,%v, want zero values and an error", digest, quality, err)
			}
		})
	}
}
