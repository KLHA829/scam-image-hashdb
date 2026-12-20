package canonical

import (
	"bytes"
	"encoding/binary"
	"image/color"
	"slices"
	"testing"
)

func webpChunk(kind string, payload []byte) []byte {
	out := make([]byte, 8+len(payload)+len(payload)%2)
	copy(out, kind)
	binary.LittleEndian.PutUint32(out[4:], uint32(len(payload)))
	copy(out[8:], payload)
	return out
}

func riffWebP(chunks ...[]byte) []byte {
	data := append([]byte("RIFF....WEBP"), bytes.Join(chunks, nil)...)
	binary.LittleEndian.PutUint32(data[4:], uint32(len(data)-8))
	return data
}

func canvas(w, h int, flags byte) []byte {
	payload := make([]byte, 10)
	payload[0] = flags
	for i := range 3 {
		payload[4+i] = byte((w - 1) >> (8 * i))
		payload[7+i] = byte((h - 1) >> (8 * i))
	}
	return webpChunk("VP8X", payload)
}

func losslessWebP(w, h int) []byte {
	header := []byte{0x2f, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(header[1:], uint32(w-1)|uint32(h-1)<<14|1<<28)
	// No transforms or cache, five single-symbol Huffman trees. Every
	// pixel has R=3, G=100, B=200, A=128, regardless of the frame size.
	payload := append(header, 0x28, 0x59, 0x07, 0x8a, 0x5c, 0xc0, 0)
	return riffWebP(webpChunk("VP8L", payload))
}

// Synthetic 160x160 solid gray VP8 key frame, generated once with
// convert -size 160x160 xc:'#808080' -quality 75 webp:- (RIFF header removed).
func grayVP8() []byte {
	return webpChunk("VP8 ", []byte{
		0x70, 0x08, 0x00, 0x9d, 0x01, 0x2a, 0xa0, 0x00, 0xa0, 0x00, 0x3e, 0x91,
		0x48, 0xa4, 0x4d, 0x25, 0xa4, 0x23, 0xa2, 0x20, 0x68, 0x00, 0xb0, 0x12,
		0x09, 0x69, 0x6e, 0xe1, 0x75, 0xf0, 0x00, 0x49, 0x3b, 0xf2, 0xd7, 0xa3,
		0x2f, 0x11, 0xcb, 0x5e, 0x8c, 0xbc, 0x47, 0x2d, 0x7a, 0x32, 0xf1, 0x1c,
		0xb5, 0xe8, 0xcb, 0xc4, 0x72, 0xd7, 0xa3, 0x2f, 0x11, 0xcb, 0x5e, 0x8c,
		0xbc, 0x47, 0x2d, 0x7a, 0x32, 0xf1, 0x1c, 0xb5, 0xe8, 0xcb, 0xc4, 0x72,
		0xd7, 0xa3, 0x22, 0x00, 0x00, 0xfd, 0x9c, 0, 0, 0, 0, 0, 0, 0,
	})
}

func TestWebPAlpha(t *testing.T) {
	lossless := losslessWebP(160, 160)
	for _, data := range [][]byte{lossless, riffWebP(canvas(160, 160, 0x10), lossless[12:])} {
		out := requireFrame(t, data, 160, 160)
		if got := out.NRGBAAt(159, 159); got != (color.NRGBA{129, 177, 227, 255}) {
			t.Fatalf("lossless pixel = %v", got)
		}
	}
	opaque := requireFrame(t, riffWebP(grayVP8()), 160, 160)
	alpha := make([]byte, 1+160*160)
	alpha[2], alpha[3] = 128, 255
	data := riffWebP(canvas(160, 160, 0x10), webpChunk("ALPH", alpha), grayVP8())
	out := requireFrame(t, data, 160, 160)
	gray := opaque.NRGBAAt(1, 0).R
	if gray < 120 || gray > 135 {
		t.Fatalf("lossy gray = %d", gray)
	}
	half := byte(255 - ((255-int(gray))*128+127)/255)
	if out.NRGBAAt(0, 0) != (color.NRGBA{255, 255, 255, 255}) ||
		out.NRGBAAt(1, 0) != (color.NRGBA{half, half, half, 255}) ||
		out.NRGBAAt(2, 0) != opaque.NRGBAAt(2, 0) {
		t.Fatal("lossy alpha mismatch")
	}
	// Compressed ALPH uses the VP8L stream's green channel (100).
	compressed := append([]byte{1}, lossless[25:]...)
	out = requireFrame(t, riffWebP(canvas(160, 160, 0x10), webpChunk("ALPH", compressed), grayVP8()), 160, 160)
	want := byte(255 - ((255-int(gray))*100+127)/255)
	if got := out.NRGBAAt(1, 0); got != (color.NRGBA{want, want, want, 255}) {
		t.Fatalf("compressed alpha pixel = %v, want gray %d", got, want)
	}
}

func TestWebPMetadata(t *testing.T) {
	frame := losslessWebP(160, 160)[12:]
	for _, flag := range []byte{0x20, 0x08, 0x02} {
		requireError(t, riffWebP(canvas(160, 160, flag), frame), ErrUnsupported)
	}
	for _, kind := range []string{"ICCP", "EXIF", "ANIM", "ANMF"} {
		t.Run(kind, func(t *testing.T) {
			requireError(t, riffWebP(frame, webpChunk(kind, nil)), ErrUnsupported)
		})
	}
	requireError(t, riffWebP(frame, grayVP8()), ErrUnsupported)
	withMetadata := func(n int) []byte {
		return riffWebP(canvas(160, 160, 0x14), frame,
			webpChunk("XMP ", make([]byte, 128<<10)), webpChunk("test", make([]byte, n)))
	}
	requireFrame(t, withMetadata(128<<10), 160, 160)
	requireError(t, withMetadata((128<<10)+1), ErrOverBudget)
}

func TestWebPHeaders(t *testing.T) {
	frame := losslessWebP(160, 160)[12:]
	c := canvas(160, 160, 0x10)
	requireError(t, riffWebP(c, losslessWebP(4097, 4097)[12:]), ErrOverBudget)
	requireError(t, riffWebP(canvas(1<<24, 1<<24, 0), frame), ErrOverBudget)
	requireError(t, riffWebP(c, losslessWebP(161, 160)[12:]), ErrMalformed)
	requireError(t, riffWebP(canvas(165, 160, 0), grayVP8()), ErrMalformed)
	requireError(t, riffWebP(c, grayVP8()), ErrMalformed)
	requireError(t, riffWebP(c, c, frame), ErrMalformed)
	requireError(t, riffWebP(canvas(160, 160, 1), frame), ErrMalformed)
	requireError(t, riffWebP(webpChunk("ALPH", nil), grayVP8()), ErrMalformed)
	requireError(t, riffWebP(c, webpChunk("ALPH", []byte{2, 1}), grayVP8()), ErrMalformed)
	requireError(t, riffWebP(c, webpChunk("ALPH", []byte{0, 1}), grayVP8()), ErrMalformed)
	requireError(t, riffWebP(c, webpChunk("ALPH", []byte{1, 1}), frame), ErrMalformed)
	requireError(t, riffWebP(webpChunk("VP8L", nil)), ErrMalformed)
	requireError(t, riffWebP(webpChunk("VP8L", frame[8:13])), ErrMalformed)
	requireError(t, riffWebP(webpChunk("VP8 ", []byte{0})), ErrMalformed)
	requireError(t, riffWebP(slices.Concat(frame, []byte("extra"))), ErrMalformed)
	missingPad := webpChunk("test", []byte{1})
	requireError(t, riffWebP(frame, missingPad[:9]), ErrMalformed)
	badVersion := bytes.Clone(frame)
	badVersion[12] |= 0x20
	requireError(t, riffWebP(badVersion), ErrMalformed)
	binary.LittleEndian.PutUint32(frame[4:], 0xffffffff)
	requireError(t, riffWebP(frame), ErrMalformed)
}
