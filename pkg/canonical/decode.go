// Package canonical decodes a single JPEG, PNG or WebP frame for canonical-v1.
// It accepts 8-bit grayscale and RGB with optional straight alpha, applies
// JPEG EXIF orientation, and composites over white in encoded sample space.
// It preserves the complete frame without resizing, cropping or color management.
//
// Input is limited to 5 MiB, 160–4096 pixels per edge and 16,777,216 pixels.
// The 256 KiB metadata budget counts encoded payloads cumulatively across
// JPEG APP/COM segments, optional PNG chunks and WebP metadata chunks.
// Embedded ICC profiles (including sRGB), PNG/WebP EXIF, animations and
// indexed PNGs are unsupported.
package canonical

import (
	"bytes"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"io"

	"golang.org/x/image/webp"
)

const (
	// Version identifies this pixel canonicalization contract.
	Version = "canonical-v1"
	// MaxBytes is the inclusive limit on the encoded input size.
	MaxBytes = 5 << 20

	minEdge     = 160
	maxEdge     = 4096
	maxPixels   = 16_777_216
	maxMetadata = 256 << 10
)

var (
	// ErrUnsupported indicates an unrecognized format or excluded feature.
	ErrUnsupported = errors.New("canonical: unsupported image format or feature")
	// ErrOverBudget indicates a size, dimension or metadata limit violation.
	ErrOverBudget = errors.New("canonical: image outside size limits")
	// ErrMalformed indicates corrupt or inconsistent data in a recognized format.
	ErrMalformed = errors.New("canonical: malformed image")
)

// Decode returns an opaque, zero-origin image in display orientation.
// The caller owns the result. Decode neither modifies nor retains data.
// Use errors.Is to distinguish ErrUnsupported, ErrOverBudget and ErrMalformed.
func Decode(data []byte) (*image.NRGBA, error) {
	if len(data) > MaxBytes {
		return nil, ErrOverBudget
	}
	// Check all container metadata before the codec can allocate a frame.
	// Some decoders stop reading as soon as the first frame is complete.
	h := header{orientation: 1}
	var decode func(io.Reader) (image.Image, error)
	var err error
	switch {
	case bytes.HasPrefix(data, []byte("\xff\xd8")):
		decode = jpeg.Decode
		err = h.checkJPEG(data[2:])
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		decode = png.Decode
		err = h.checkPNG(data[8:])
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		decode = webp.Decode
		err = h.checkWebP(data)
	default:
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, err
	}
	src, err := decode(bytes.NewReader(data))
	if err != nil {
		var jpegFeature jpeg.UnsupportedError
		var pngFeature png.UnsupportedError
		if errors.As(err, &jpegFeature) || errors.As(err, &pngFeature) {
			return nil, ErrUnsupported
		}
		return nil, ErrMalformed
	}
	if src.Bounds() != (image.Rectangle{Max: h.size}) {
		return nil, ErrMalformed
	}
	return pixels(src, h.orientation)
}

type header struct {
	size        image.Point
	orientation uint16
	metadata    int
}

func (h *header) dimensions(width, height uint32) error {
	if width == 0 || height == 0 {
		return ErrMalformed
	}
	if width < minEdge || width > maxEdge || height < minEdge || height > maxEdge ||
		uint64(width)*uint64(height) > maxPixels {
		return ErrOverBudget
	}
	// An extended WebP declares dimensions twice, on the canvas and the frame.
	size := image.Pt(int(width), int(height))
	if h.size.X != 0 && h.size != size {
		return ErrMalformed
	}
	h.size = size
	return nil
}

func (h *header) addMetadata(payload []byte) error {
	if len(payload) > maxMetadata-h.metadata {
		return ErrOverBudget
	}
	h.metadata += len(payload)
	return nil
}
