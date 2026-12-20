package canonical

import (
	"bytes"
	"errors"
	"image"
	"image/png"
	"testing"
)

func requireFrame(t *testing.T, data []byte, w, h int) *image.NRGBA {
	t.Helper()
	got, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Bounds() != image.Rect(0, 0, w, h) || !got.Opaque() {
		t.Fatalf("expected an opaque %dx%d frame at the origin", w, h)
	}
	return got
}

func requireError(t *testing.T, data []byte, want error) {
	t.Helper()
	got, err := Decode(data)
	if got != nil || !errors.Is(err, want) {
		t.Fatalf("Decode returned image=%t, err=%v, want nil and %v", got != nil, err, want)
	}
}

func TestContract(t *testing.T) {
	if Version != "canonical-v1" || MaxBytes != 5<<20 {
		t.Fatalf("unexpected contract %q, %d", Version, MaxBytes)
	}
	for _, data := range [][]byte{nil, []byte("GIF89a"), []byte("RIFF....WAVE"), []byte("not an image")} {
		requireError(t, data, ErrUnsupported)
	}
}

func TestEncodedByteLimit(t *testing.T) {
	// Make a valid file exactly at MaxBytes without exceeding the metadata cap.
	var buf bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.NoCompression}
	if err := encoder.Encode(&buf, image.NewGray(image.Rect(0, 0, 2048, 2500))); err != nil {
		t.Fatal(err)
	}
	padding := MaxBytes - buf.Len() - 12
	data := beforeIEND(buf.Bytes(), textChunk(padding))
	if len(data) != MaxBytes {
		t.Fatalf("fixture length %d, want %d", len(data), MaxBytes)
	}
	requireFrame(t, data, 2048, 2500)
	requireError(t, append(data, 0), ErrOverBudget)
}

func TestFrameLimits(t *testing.T) {
	for _, size := range []image.Point{{160, 160}, {160, 4096}, {4096, 160}, {4096, 4096}} {
		requireFrame(t, losslessWebP(size.X, size.Y), size.X, size.Y)
	}
	for _, size := range []image.Point{{159, 160}, {160, 159}, {4097, 160}, {160, 4097}, {16384, 16384}} {
		requireError(t, losslessWebP(size.X, size.Y), ErrOverBudget)
	}
}

func TestIndependentDecodes(t *testing.T) {
	data := losslessWebP(163, 197)
	original := bytes.Clone(data)
	a := requireFrame(t, data, 163, 197)
	b := requireFrame(t, data, 163, 197)
	if !bytes.Equal(original, data) || !bytes.Equal(a.Pix, b.Pix) {
		t.Fatal("input mutated or repeated decode produced different pixels")
	}
	a.Pix[0] ^= 0xff
	if a.Pix[0] == b.Pix[0] || !bytes.Equal(original, data) {
		t.Fatal("decoder returned aliased pixels")
	}
}

func TestTruncatedAndConcatenatedFrames(t *testing.T) {
	gray := image.NewGray(image.Rect(0, 0, 160, 160))
	for _, data := range [][]byte{encodePNG(t, gray), encodeJPEG(t, gray), losslessWebP(160, 160)} {
		for i := range len(data) {
			got, err := Decode(data[:i])
			if got != nil || (!errors.Is(err, ErrUnsupported) && !errors.Is(err, ErrMalformed)) {
				t.Fatalf("prefix %d of %d bytes returned image=%t, err=%v", i, len(data), got != nil, err)
			}
		}
		requireError(t, bytes.Repeat(data, 2), ErrMalformed)
	}
}

func BenchmarkDecode(b *testing.B) {
	rect := image.Rect(0, 0, 2048, 1536)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"PNGAlpha", encodePNG(b, image.NewNRGBA(rect))},
		{"JPEG", encodeJPEG(b, image.NewRGBA(rect))},
		{"VP8L", losslessWebP(rect.Dx(), rect.Dy())},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Decode(tc.data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
