package canonical

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/color/palette"
	"image/png"
	"slices"
	"testing"
)

func encodePNG(t testing.TB, src image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, src); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func pngChunk(kind string, payload []byte) []byte {
	out := make([]byte, len(payload)+12)
	binary.BigEndian.PutUint32(out, uint32(len(payload)))
	copy(out[4:], kind)
	copy(out[8:], payload)
	binary.BigEndian.PutUint32(out[len(out)-4:], crc32.ChecksumIEEE(out[4:len(out)-4]))
	return out
}

func textChunk(n int) []byte {
	payload := bytes.Repeat([]byte{'x'}, n)
	copy(payload, "Comment\x00")
	return pngChunk("tEXt", payload)
}

func beforeIEND(data, extra []byte) []byte {
	return slices.Concat(data[:len(data)-12], extra, data[len(data)-12:])
}

func TestPNGWhiteComposite(t *testing.T) {
	// Every channel and alpha combination, including hidden RGB at alpha 0.
	src := image.NewNRGBA(image.Rect(0, 0, 256, 256))
	for a := range 256 {
		for c := range 256 {
			src.SetNRGBA(c, a, color.NRGBA{uint8(c), 127, uint8(255 - c), uint8(a)})
		}
	}
	out := requireFrame(t, encodePNG(t, src), 256, 256)
	for a := range 256 {
		for c := range 256 {
			blend := func(v int) byte { return byte(255 - ((255-v)*a+127)/255) }
			want := color.NRGBA{blend(c), blend(127), blend(255 - c), 255}
			if got := out.NRGBAAt(c, a); got != want {
				t.Fatalf("channel %d alpha %d: got %v, want %v", c, a, got, want)
			}
		}
	}
}

func TestPNGColorModels(t *testing.T) {
	rect := image.Rect(0, 0, 160, 165)
	rgb := image.NewRGBA(rect)
	for i := 3; i < len(rgb.Pix); i += 4 {
		rgb.Pix[i] = 255
	}
	rgb.SetRGBA(159, 164, color.RGBA{1, 2, 3, 255})
	out := requireFrame(t, encodePNG(t, rgb), 160, 165)
	if got := out.NRGBAAt(159, 164); got != (color.NRGBA{1, 2, 3, 255}) {
		t.Fatalf("bottom-right pixel = %v", got)
	}
	gray := image.NewGray(rect)
	gray.SetGray(0, 0, color.Gray{Y: 91})
	data := encodePNG(t, gray)
	out = requireFrame(t, data, 160, 165)
	if got := out.NRGBAAt(0, 0); got != (color.NRGBA{91, 91, 91, 255}) {
		t.Fatalf("gray pixel = %v", got)
	}
	transparent := slices.Concat(data[:33], pngChunk("tRNS", []byte{0, 91}), data[33:])
	out = requireFrame(t, transparent, 160, 165)
	if got := out.NRGBAAt(0, 0); got != (color.NRGBA{255, 255, 255, 255}) {
		t.Fatalf("tRNS pixel = %v", got)
	}
	requireError(t, encodePNG(t, image.NewGray16(rect)), ErrUnsupported)
	requireError(t, encodePNG(t, image.NewNRGBA64(rect)), ErrUnsupported)
	requireError(t, encodePNG(t, image.NewPaletted(rect, palette.Plan9)), ErrUnsupported)
}

func TestPNGGrayAlpha(t *testing.T) {
	// image/png's encoder does not emit color type 4.
	ihdr := []byte{0, 0, 0, 160, 0, 0, 0, 160, 8, 4, 0, 0, 0}
	row := append([]byte{0}, bytes.Repeat([]byte{100, 128}, 160)...)
	var compressed bytes.Buffer
	z := zlib.NewWriter(&compressed)
	if _, err := z.Write(bytes.Repeat(row, 160)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	data := slices.Concat([]byte("\x89PNG\r\n\x1a\n"), pngChunk("IHDR", ihdr),
		pngChunk("IDAT", compressed.Bytes()), pngChunk("IEND", nil))
	out := requireFrame(t, data, 160, 160)
	if got := out.NRGBAAt(0, 0); got != (color.NRGBA{177, 177, 177, 255}) {
		t.Fatalf("gray+alpha pixel = %v", got)
	}
}

func TestPNGMetadata(t *testing.T) {
	data := encodePNG(t, image.NewGray(image.Rect(0, 0, 160, 160)))
	for _, kind := range []string{"acTL", "fcTL", "fdAT", "iCCP", "eXIf", "ABCD"} {
		t.Run(kind, func(t *testing.T) {
			requireError(t, beforeIEND(data, pngChunk(kind, nil)), ErrUnsupported)
		})
	}
	srgb := slices.Concat(data[:33], pngChunk("sRGB", []byte{0}), data[33:])
	requireFrame(t, srgb, 160, 160)
	first := slices.Concat(data[:33], textChunk(128<<10), data[33:])
	requireFrame(t, beforeIEND(first, textChunk(128<<10)), 160, 160)
	requireError(t, beforeIEND(first, textChunk((128<<10)+1)), ErrOverBudget)
}

func TestPNGMalformed(t *testing.T) {
	data := encodePNG(t, image.NewGray(image.Rect(0, 0, 160, 160)))
	ihdr := bytes.Clone(data[16:29])
	ihdr[10] = 1 // Unsupported compression method from the PNG codec.
	requireError(t, slices.Concat(data[:8], pngChunk("IHDR", ihdr), data[33:]), ErrUnsupported)
	ihdr[10] = 0
	binary.BigEndian.PutUint32(ihdr, 0xffffffff)
	requireError(t, slices.Concat(data[:8], pngChunk("IHDR", ihdr)), ErrOverBudget)
	binary.BigEndian.PutUint32(ihdr, 0)
	requireError(t, slices.Concat(data[:8], pngChunk("IHDR", ihdr)), ErrMalformed)
	requireError(t, beforeIEND(data, data[8:33]), ErrMalformed)
	requireError(t, beforeIEND(data, pngChunk("a123", nil)), ErrMalformed)
	requireError(t, beforeIEND(beforeIEND(data, textChunk(12)), pngChunk("IDAT", nil)), ErrMalformed)
	badCRC := bytes.Clone(data)
	badCRC[len(data)-1] ^= 1
	requireError(t, badCRC, ErrMalformed)
	binary.BigEndian.PutUint32(data[33:], 0xffffffff)
	requireError(t, data, ErrMalformed)
}
