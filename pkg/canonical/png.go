package canonical

import "encoding/binary"

// checkPNG starts after the signature. image/png verifies the CRCs and
// compressed data. Here we enforce the container and sample restrictions.
func (h *header) checkPNG(data []byte) error {
	if len(data) < 25 || binary.BigEndian.Uint32(data) != 13 || string(data[4:8]) != "IHDR" {
		return ErrMalformed
	}
	ihdr := data[8:21]
	if err := h.dimensions(binary.BigEndian.Uint32(ihdr), binary.BigEndian.Uint32(ihdr[4:])); err != nil {
		return err
	}
	if ihdr[8] != 8 {
		return ErrUnsupported
	}
	switch ihdr[9] {
	case 0, 2, 4, 6: // Gray, RGB, gray+alpha, RGBA.
	default:
		return ErrUnsupported
	}
	data = data[25:]
	var sawIDAT, endedIDAT bool
	for len(data) >= 12 {
		length := binary.BigEndian.Uint32(data)
		if length > uint32(len(data)-12) {
			return ErrMalformed
		}
		kind := string(data[4:8])
		payload := data[8 : 8+int(length)]
		data = data[12+int(length):]
		switch kind {
		case "IHDR":
			return ErrMalformed
		case "IDAT":
			if endedIDAT {
				return ErrMalformed
			}
			sawIDAT = true
		case "IEND":
			if !sawIDAT || length != 0 || len(data) != 0 {
				return ErrMalformed
			}
			return nil
		case "acTL", "fcTL", "fdAT", "iCCP", "eXIf":
			return ErrUnsupported
		default:
			for i := range len(kind) {
				c := kind[i]
				if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
					return ErrMalformed
				}
			}
			// PLTE is an optional suggested palette on truecolor PNGs.
			if kind != "PLTE" && kind[0] <= 'Z' {
				return ErrUnsupported // Unknown critical chunk.
			}
			if err := h.addMetadata(payload); err != nil {
				return err
			}
			endedIDAT = sawIDAT
		}
	}
	return ErrMalformed
}
