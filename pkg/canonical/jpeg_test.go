package canonical

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"slices"
	"testing"
)

func encodeJPEG(t testing.TB, src image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, src, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func jpegSegment(marker byte, payload []byte) []byte {
	out := []byte{0xff, marker, 0, 0}
	binary.BigEndian.PutUint16(out[2:], uint16(len(payload)+2))
	return append(out, payload...)
}

func withEXIF(data, payload []byte) []byte {
	return slices.Concat(data[:2], jpegSegment(0xe1, payload), data[2:])
}

func exif(order binary.ByteOrder, orientation uint16) []byte {
	tiff := make([]byte, 26)
	if order == binary.LittleEndian {
		copy(tiff, "II")
	} else {
		copy(tiff, "MM")
	}
	order.PutUint16(tiff[2:], 42)
	order.PutUint32(tiff[4:], 8)
	order.PutUint16(tiff[8:], 1)
	order.PutUint16(tiff[10:], 0x0112)
	order.PutUint16(tiff[12:], 3)
	order.PutUint32(tiff[14:], 1)
	order.PutUint16(tiff[18:], orientation)
	return append([]byte("Exif\x00\x00"), tiff...)
}

func TestJPEGOrientation(t *testing.T) {
	const w, h = 193, 161
	src := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			src.SetRGBA(x, y, color.RGBA{byte(x), byte(y), 60, 255})
		}
	}
	data := encodeJPEG(t, src)
	normal := requireFrame(t, data, w, h)
	corners := func(m *image.NRGBA) [4]color.NRGBA {
		right, bottom := m.Rect.Dx()-1, m.Rect.Dy()-1
		return [4]color.NRGBA{m.NRGBAAt(0, 0), m.NRGBAAt(right, 0), m.NRGBAAt(0, bottom), m.NRGBAAt(right, bottom)}
	}
	original := corners(normal)
	if original[0].R > 10 || original[3].R < 180 || original[3].G < 150 {
		t.Fatalf("decoded gradient has unexpected corners %v", original)
	}
	// Expected source corner for each output TL, TR, BL, BR.
	for i, mapping := range [][4]int{
		{0, 1, 2, 3}, {1, 0, 3, 2}, {3, 2, 1, 0}, {2, 3, 0, 1},
		{0, 2, 1, 3}, {2, 0, 3, 1}, {3, 1, 2, 0}, {1, 3, 0, 2},
	} {
		orientation := uint16(i + 1)
		width, height := w, h
		if orientation >= 5 {
			width, height = h, w
		}
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			got := requireFrame(t, withEXIF(data, exif(order, orientation)), width, height)
			for j, c := range corners(got) {
				if c != original[mapping[j]] {
					t.Fatalf("%v orientation %d corner %d: got %v, want %v", order, orientation, j, c, original[mapping[j]])
				}
			}
		}
	}
	rotated := requireFrame(t, withEXIF(data, exif(binary.BigEndian, 6)), h, w)
	for y := range h {
		for x := range w {
			if rotated.NRGBAAt(h-1-y, x) != normal.NRGBAAt(x, y) {
				t.Fatalf("90-degree rotation changed pixel (%d,%d)", x, y)
			}
		}
	}
	noOrientation := exif(binary.LittleEndian, 6)
	binary.LittleEndian.PutUint16(noOrientation[16:], 0x0110)
	out := requireFrame(t, withEXIF(data, noOrientation), w, h)
	if !bytes.Equal(normal.Pix, out.Pix) {
		t.Fatal("EXIF without orientation changed pixels")
	}
}

func TestJPEGInvalidEXIF(t *testing.T) {
	data := encodeJPEG(t, image.NewGray(image.Rect(0, 0, 160, 165)))
	valid := exif(binary.LittleEndian, 6)
	for _, tc := range []struct {
		name   string
		offset int
		value  []byte
	}{
		{"signature", 4, []byte{1}},
		{"byte order", 6, []byte("ZZ")},
		{"magic", 8, []byte{0}},
		{"offset into header", 10, []byte{1}},
		{"offset overflow", 10, []byte{0xff, 0xff, 0xff, 0xff}},
		{"entry count", 14, []byte{0xff, 0xff}},
		{"wrong type", 18, []byte{4}},
		{"wrong count", 20, []byte{2}},
		{"zero orientation", 24, []byte{0}},
		{"out of range", 24, []byte{9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Clone(valid)
			copy(bad[tc.offset:], tc.value)
			requireError(t, withEXIF(data, bad), ErrMalformed)
		})
	}
	requireError(t, withEXIF(data, valid[:7]), ErrMalformed)
	requireError(t, withEXIF(data, valid[:26]), ErrMalformed)
	requireError(t, withEXIF(withEXIF(data, valid), valid), ErrMalformed)
	duplicate := slices.Concat(valid[:28], valid[16:])
	binary.LittleEndian.PutUint16(duplicate[14:], 2)
	requireError(t, withEXIF(data, duplicate), ErrMalformed)
	profile := bytes.Clone(valid)
	binary.LittleEndian.PutUint16(profile[16:], 0x8773)
	requireError(t, withEXIF(data, profile), ErrUnsupported)
}

func TestProgressiveJPEG(t *testing.T) {
	// A 176x160 gray image has 440 8x8 blocks. With zero DC differences
	// and no AC coefficients, each scan needs just 440 zero bits.
	dc, ac := make([]byte, 18), make([]byte, 18)
	dc[1], ac[1] = 1, 1 // One Huffman code of length 1 per table.
	ac[0] = 0x10
	first := slices.Concat([]byte{0xff, 0xd8},
		jpegSegment(0xdb, append([]byte{0}, bytes.Repeat([]byte{1}, 64)...)),
		jpegSegment(0xc2, []byte{8, 0, 160, 0, 176, 1, 1, 0x11, 0}),
		jpegSegment(0xc4, dc), jpegSegment(0xda, []byte{1, 1, 0, 0, 0, 0}), make([]byte, 55))
	last := slices.Concat(jpegSegment(0xc4, ac), jpegSegment(0xda, []byte{1, 1, 0, 1, 63, 0}),
		make([]byte, 55), []byte{0xff, 0xd9})
	exifSegment := jpegSegment(0xe1, exif(binary.BigEndian, 6))
	out := requireFrame(t, slices.Concat(first, exifSegment, last), 160, 176)
	if got := out.NRGBAAt(159, 175); got != (color.NRGBA{128, 128, 128, 255}) {
		t.Fatalf("progressive gray pixel = %v", got)
	}
	icc := jpegSegment(0xe2, []byte("ICC_PROFILE\x00"))
	requireError(t, slices.Concat(first, icc, last), ErrUnsupported)
}

func TestJPEGMetadataAfterScan(t *testing.T) {
	data := encodeJPEG(t, image.NewGray(image.Rect(0, 0, 160, 165)))
	withTail := func(tail []byte) []byte {
		return slices.Concat(data[:len(data)-2], tail, data[len(data)-2:])
	}
	requireFrame(t, withTail(jpegSegment(0xe1, exif(binary.BigEndian, 8))), 165, 160)
	requireError(t, withTail(jpegSegment(0xe2, []byte("ICC_PROFILE\x00"))), ErrUnsupported)
	requireError(t, withTail(jpegSegment(0xe2, []byte("MPF\x00"))), ErrUnsupported)
	// Four APP segments before the scan, one comment after it.
	apps := bytes.Repeat(jpegSegment(0xe3, make([]byte, 65532)), 4)
	data = slices.Concat(data[:2], apps, data[2:])
	requireFrame(t, withTail(jpegSegment(0xfe, make([]byte, 16))), 160, 165)
	requireError(t, withTail(jpegSegment(0xfe, make([]byte, 17))), ErrOverBudget)
}

func TestJPEGHeaderFirst(t *testing.T) {
	// No entropy data is needed to identify an excluded frame.
	sof := func(precision, components byte, width uint16) []byte {
		payload := make([]byte, 6+3*int(components))
		payload[0], payload[2], payload[5] = precision, 160, components
		binary.BigEndian.PutUint16(payload[3:], width)
		return append([]byte{0xff, 0xd8}, jpegSegment(0xc0, payload)...)
	}
	requireError(t, sof(8, 4, 160), ErrUnsupported) // CMYK or YCCK
	requireError(t, sof(12, 3, 160), ErrUnsupported)
	requireError(t, sof(8, 1, 4097), ErrOverBudget)
	requireError(t, sof(8, 1, 159), ErrOverBudget)
	requireError(t, []byte{0xff, 0xd8, 0xff, 0xe1, 0, 1}, ErrMalformed)
	requireError(t, []byte{0xff, 0xd8, 0xff, 0xda, 0, 2}, ErrMalformed)
	requireError(t, []byte{0xff, 0xd8, 1}, ErrMalformed)
	requireError(t, []byte{0xff, 0xd8, 0xff, 0xc0, 0, 2}, ErrMalformed)
	requireError(t, []byte{0xff, 0xd8, 0xff, 0xc0, 0, 8, 8, 0, 160, 0, 160, 1}, ErrMalformed)
	requireError(t, []byte{0xff, 0xd8, 0xff, 0xc3, 0, 2}, ErrUnsupported)
}
