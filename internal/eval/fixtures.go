// Package eval generates only fictional illustrations. The renderer has no
// platform font or network dependency and never reads private image folders.
package eval

import (
	"image"
	"image/color"
	"image/draw"
	"math/rand/v2"
)

type canvas struct {
	*image.NRGBA
	rng *rand.Rand
}

func (c canvas) fill(x, y, w, h int, rgb uint32) {
	col := color.NRGBA{R: byte(rgb >> 16), G: byte(rgb >> 8), B: byte(rgb), A: 255}
	draw.Draw(c, image.Rect(x, y, x+w, y+h), image.NewUniform(col), image.Point{}, draw.Src)
}

func (c canvas) lines(x, y, w, n, gap int, ink uint32) {
	for i := range n {
		right := x + w - c.rng.IntN(w/3)
		for j := x; j < right; j += 10 {
			if c.rng.IntN(6) == 0 {
				continue
			}
			c.fill(j, y+i*gap, 8, 2, ink)
			c.fill(j+c.rng.IntN(6), y+i*gap, 2, 8, ink)
			c.fill(j, y+i*gap+6, 7, 2, ink)
		}
	}
}

// Original bitmap lettering for the two-character greeting 早晨.
func (c canvas) greeting(x, y, scale int) {
	glyphs := [2][12]uint16{
		{0x3fc, 0x204, 0x204, 0x3fc, 0x204, 0x3fc, 0x030, 0x030, 0xfff, 0x030, 0x030, 0x030},
		{0x3fc, 0x204, 0x3fc, 0x204, 0x3fc, 0x000, 0x7fe, 0x400, 0x5fc, 0x480, 0x5fa, 0x988},
	}
	for i, g := range glyphs {
		for row, bits := range g {
			for col := range 12 {
				if bits&(1<<(11-col)) != 0 {
					c.fill(x+(i*14+col)*scale, y+row*scale, scale, scale, 0x892039)
				}
			}
		}
	}
}

func generate(kind string, index int) *image.NRGBA {
	r := rand.New(rand.NewPCG(0x484b, uint64(index+1)))
	c := canvas{image.NewNRGBA(image.Rect(0, 0, 320, 256)), r}
	accent := r.Uint32() & 0x7f7f7f
	c.fill(0, 0, 320, 256, 0xffffff)
	switch kind {
	case "greeting":
		c.fill(0, 0, 320, 256, 0xf5e2c5|accent)
		for range 20 {
			x, y := r.IntN(320), r.IntN(256)
			c.fill(x-4, y, 8, 60, 0x258156)
			c.fill(x-12, y-4, 24, 8, 0xf87283)
			c.fill(x-4, y-12, 8, 24, 0xf87283)
			c.fill(x-3, y-3, 6, 6, 0xffde44)
		}
		c.greeting(12+r.IntN(90), 16+r.IntN(154), 4+r.IntN(5))
	case "receipt":
		c.fill(0, 0, 320, 30+r.IntN(30), accent)
		x := 110 + r.IntN(100)
		for i := range 22 {
			c.fill(x+i, 80+i, 6, 6, 0x14894f)
			c.fill(x+22+i, 102-i, 6, 6, 0x14894f)
		}
		c.lines(80, 122, 160, 1, 12, 0x151515)
		c.lines(22, 156, 270, 4, 18, 0x515151)
	case "notice":
		c.fill(6, 6, 308, 26, accent)
		c.lines(18, 42, 280, 12, 16, 0x404040)
		c.fill(6, 242, 308, 4, accent)
	case "sparse":
		if index%2 == 0 {
			c.fill(0, 0, 320, 256, 0x171717)
			accent = 0xeeeeee
		}
		c.lines(10, 30+r.IntN(110), 200, 1+r.IntN(4), 18, accent)
	case "synthetic":
		for range 120 {
			c.fill(r.IntN(310), r.IntN(250), 10+r.IntN(84), 10+r.IntN(48), r.Uint32())
		}
		c.fill(14, 12, 292, 50, accent)
		c.lines(20, 20, 260, 2, 18, 0xffffff)
		c.fill(20, 100, 200, 140, 0xffffff)
		c.lines(26, 110, 180, 8, 15, 0x111111)
	}
	return c.NRGBA
}
