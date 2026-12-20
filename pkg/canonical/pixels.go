package canonical

import (
	"image"
	"image/draw"
)

func pixels(src image.Image, orientation uint16) (*image.NRGBA, error) {
	switch m := src.(type) {
	case *image.NRGBA: // PNG or lossless WebP, owned by the decoder.
		for i := 0; i < len(m.Pix); i += 4 {
			overWhite(m.Pix[i:i+4], m.Pix[i+3])
		}
		return m, nil
	case *image.NYCbCrA: // Lossy WebP stores straight alpha separately.
		dst := opaqueRGB(&m.YCbCr)
		for y := range dst.Rect.Dy() {
			for x := range dst.Rect.Dx() {
				i := dst.PixOffset(x, y)
				overWhite(dst.Pix[i:i+4], m.A[m.AOffset(x, y)])
			}
		}
		return dst, nil
	case *image.Gray, *image.YCbCr, *image.RGBA:
		if orientation == 1 {
			return opaqueRGB(m), nil
		}
		return orientJPEG(m.(image.RGBA64Image), orientation), nil
	default:
		return nil, ErrUnsupported
	}
}

// Straight alpha over white, rounded to the nearest 8-bit sample. Blending
// after conversion through premultiplied 8-bit RGBA would lose precision.
func overWhite(pixel []byte, alpha byte) {
	if alpha == 255 {
		return
	}
	a := int(alpha)
	for i := range 3 {
		pixel[i] = byte((int(pixel[i])*a + 255*(255-a) + 127) / 255)
	}
	pixel[3] = 255
}

func opaqueRGB(src image.Image) *image.NRGBA {
	// JPEG and 8-bit truecolor PNG only produce RGBA for opaque pixels.
	// In that case RGBA and NRGBA have identical bytes.
	if m, ok := src.(*image.RGBA); ok {
		return (*image.NRGBA)(m)
	}
	dst := image.NewRGBA(src.Bounds())
	draw.Draw(dst, dst.Rect, src, image.Point{}, draw.Src)
	return (*image.NRGBA)(dst)
}

// Read opaque JPEG samples directly into their final positions, avoiding
// an intermediate full-size RGB buffer for grayscale and YCbCr images.
func orientJPEG(src image.RGBA64Image, orientation uint16) *image.NRGBA {
	w, h := src.Bounds().Dx(), src.Bounds().Dy()
	bounds := src.Bounds()
	if orientation >= 5 {
		bounds = image.Rect(0, 0, h, w)
	}
	dst := image.NewNRGBA(bounds)
	for y := range bounds.Dy() {
		for x := range bounds.Dx() {
			sx, sy := x, y
			switch orientation {
			case 2:
				sx = w - 1 - x
			case 3:
				sx, sy = w-1-x, h-1-y
			case 4:
				sy = h - 1 - y
			case 5:
				sx, sy = y, x
			case 6:
				sx, sy = y, h-1-x
			case 7:
				sx, sy = w-1-y, h-1-x
			case 8:
				sx, sy = w-1-y, x
			}
			dst.SetRGBA64(x, y, src.RGBA64At(sx, sy))
		}
	}
	return dst
}
