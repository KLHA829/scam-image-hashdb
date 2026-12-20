package canonical

import "encoding/binary"

// checkWebP validates both the VP8X canvas and the inner bitstream header.
// webp.DecodeConfig may return at VP8X, before seeing ALPH or the frame.
func (h *header) checkWebP(data []byte) error {
	if binary.LittleEndian.Uint32(data[4:]) != uint32(len(data)-8) {
		return ErrMalformed
	}
	data = data[12:]
	first := true
	var alphaFlag, sawAlpha, sawFrame bool
	for len(data) >= 8 {
		length := binary.LittleEndian.Uint32(data[4:])
		if length > uint32(len(data)-8) {
			return ErrMalformed
		}
		kind := string(data[:4])
		payload := data[8 : 8+int(length)]
		data = data[8+int(length):]
		if length&1 != 0 {
			if len(data) == 0 || data[0] != 0 {
				return ErrMalformed
			}
			data = data[1:]
		}
		switch kind {
		case "VP8X":
			if !first || len(payload) != 10 {
				return ErrMalformed
			}
			flags := payload[0]
			if flags&(0x20|0x08|0x02) != 0 { // ICC, EXIF or animation.
				return ErrUnsupported
			}
			if flags&0xc1 != 0 || little24(payload[1:]) != 0 {
				return ErrMalformed
			}
			alphaFlag = flags&0x10 != 0
			if err := h.dimensions(little24(payload[4:])+1, little24(payload[7:])+1); err != nil {
				return err
			}
		case "ANIM", "ANMF", "EXIF", "ICCP":
			return ErrUnsupported
		case "ALPH":
			if !alphaFlag || sawAlpha || sawFrame || len(payload) < 2 {
				return ErrMalformed
			}
			compression := payload[0] & 3
			if payload[0]&0xe0 != 0 || compression > 1 {
				return ErrMalformed
			}
			if compression == 0 && len(payload)-1 != h.size.X*h.size.Y {
				return ErrMalformed
			}
			sawAlpha = true
		case "VP8 ", "VP8L":
			if sawFrame {
				return ErrUnsupported
			}
			// Only lossy VP8 stores transparency in an ALPH chunk.
			if (kind == "VP8L" && sawAlpha) || (kind == "VP8 " && alphaFlag != sawAlpha) {
				return ErrMalformed
			}
			if err := h.checkWebPFrame(kind, payload); err != nil {
				return err
			}
			sawFrame = true
		default:
			if err := h.addMetadata(payload); err != nil {
				return err
			}
		}
		first = false
	}
	if !sawFrame || len(data) != 0 {
		return ErrMalformed
	}
	return nil
}

func (h *header) checkWebPFrame(kind string, payload []byte) error {
	if kind == "VP8L" {
		if len(payload) < 5 || payload[0] != 0x2f {
			return ErrMalformed
		}
		bits := binary.LittleEndian.Uint32(payload[1:])
		if bits>>29 != 0 { // VP8L version
			return ErrMalformed
		}
		return h.dimensions((bits&0x3fff)+1, ((bits>>14)&0x3fff)+1)
	}
	// VP8 must contain one visible key frame with a defined profile (0–3).
	if len(payload) < 10 || payload[0]&0x19 != 0x10 || string(payload[3:6]) != "\x9d\x01\x2a" {
		return ErrMalformed
	}
	width := binary.LittleEndian.Uint16(payload[6:]) & 0x3fff
	height := binary.LittleEndian.Uint16(payload[8:]) & 0x3fff
	return h.dimensions(uint32(width), uint32(height))
}

func little24(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
}
