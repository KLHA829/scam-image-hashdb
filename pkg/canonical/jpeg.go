package canonical

import (
	"bytes"
	"encoding/binary"
)

// checkJPEG starts after SOI. APP and COM markers can also occur between
// scans in a progressive JPEG, so stopping at the first SOS is insufficient.
func (h *header) checkJPEG(data []byte) error {
	var inScan, sawScan, sawEXIF bool
	for len(data) > 0 {
		if inScan {
			i := bytes.IndexByte(data, 0xff)
			if i < 0 {
				return ErrMalformed
			}
			data = data[i:]
		}
		if data[0] != 0xff {
			return ErrMalformed
		}
		for len(data) > 0 && data[0] == 0xff {
			data = data[1:]
		}
		if len(data) == 0 {
			return ErrMalformed
		}
		marker := data[0]
		data = data[1:]
		if inScan && (marker == 0 || marker >= 0xd0 && marker <= 0xd7) {
			continue // Stuffed 0xff or restart marker.
		}
		inScan = false
		if marker == 0xd9 { // EOI
			if !sawScan || len(data) != 0 {
				return ErrMalformed
			}
			return nil
		}
		if len(data) < 2 {
			return ErrMalformed
		}
		n := int(binary.BigEndian.Uint16(data))
		if n < 2 || n > len(data) {
			return ErrMalformed
		}
		payload := data[2:n]
		data = data[n:]
		switch {
		case marker >= 0xc0 && marker <= 0xc2: // SOF0, SOF1 or SOF2
			if err := h.checkSOF(payload); err != nil {
				return err
			}
		case marker == 0xda: // SOS
			if h.size.X == 0 {
				return ErrMalformed
			}
			inScan, sawScan = true, true
		case marker >= 0xe0 && marker <= 0xef || marker == 0xfe: // APPn or COM
			if err := h.addMetadata(payload); err != nil {
				return err
			}
			if marker == 0xe2 && (bytes.HasPrefix(payload, []byte("ICC_PROFILE")) ||
				bytes.HasPrefix(payload, []byte("MPF\x00"))) {
				return ErrUnsupported
			}
			if marker == 0xe1 && bytes.HasPrefix(payload, []byte("Exif")) {
				if sawEXIF || !bytes.HasPrefix(payload, []byte("Exif\x00\x00")) {
					return ErrMalformed
				}
				sawEXIF = true
				orientation, err := exifOrientation(payload[6:])
				if err != nil {
					return err
				}
				h.orientation = orientation
			}
		case marker == 0xc4 || marker == 0xdb || marker == 0xdd:
			// The JPEG decoder validates Huffman/quantization tables and DRI.
		default:
			return ErrUnsupported
		}
	}
	return ErrMalformed
}

func (h *header) checkSOF(payload []byte) error {
	if h.size.X != 0 || len(payload) < 6 {
		return ErrMalformed
	}
	components := int(payload[5])
	if payload[0] != 8 || (components != 1 && components != 3) {
		return ErrUnsupported
	}
	if len(payload) != 6+3*components {
		return ErrMalformed
	}
	width := binary.BigEndian.Uint16(payload[3:])
	height := binary.BigEndian.Uint16(payload[1:])
	return h.dimensions(uint32(width), uint32(height))
}

// Only IFD0 describes the primary image. Never follow thumbnail or sub-IFD
// pointers, which can have their own unrelated orientation.
func exifOrientation(tiff []byte) (uint16, error) {
	if len(tiff) < 8 {
		return 0, ErrMalformed
	}
	var order binary.ByteOrder
	switch string(tiff[:2]) {
	case "II":
		order = binary.LittleEndian
	case "MM":
		order = binary.BigEndian
	default:
		return 0, ErrMalformed
	}
	offset := order.Uint32(tiff[4:])
	// Reserve two bytes for the count and four for the next-IFD pointer.
	if order.Uint16(tiff[2:]) != 42 || offset < 8 || offset > uint32(len(tiff)-6) {
		return 0, ErrMalformed
	}
	dir := tiff[offset:]
	count := int(order.Uint16(dir))
	if count > (len(dir)-6)/12 {
		return 0, ErrMalformed
	}
	var orientation uint16
	for i := range count {
		entry := dir[2+12*i:]
		switch order.Uint16(entry) {
		case 0x8773: // ICC profile
			return 0, ErrUnsupported
		case 0x0112: // Orientation must be one inline SHORT.
			if orientation != 0 || order.Uint16(entry[2:]) != 3 || order.Uint32(entry[4:]) != 1 {
				return 0, ErrMalformed
			}
			orientation = order.Uint16(entry[8:])
			if orientation < 1 || orientation > 8 {
				return 0, ErrMalformed
			}
		}
	}
	if orientation == 0 {
		return 1, nil
	}
	return orientation, nil
}
