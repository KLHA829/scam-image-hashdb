// Package pack encodes deterministic SIHDB001 snapshots. It contains no policy
// for WhatsApp actions: even an exact match identifies a file, not a sender.
package pack

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
)

const (
	Magic         = "SIHDB001"
	HeaderSize    = 24
	RowSize       = 80
	MaxRows       = 250_000
	MaxCompressed = 24 << 20
	MaxVersion    = 1<<53 - 1
)

type Tier uint8

const (
	Curated Tier = 1
	Feed    Tier = 2
	Allow   Tier = 3
)

// Row holds only information needed by the matcher. Campaign is a dense
// positive identifier local to this snapshot. Expires is the exclusive UTC
// day since the Unix epoch; only suppression rows have no expiry.
type Row struct {
	Image    fingerprint.Image
	Campaign uint32
	Tier     Tier
	Expires  uint32
}

func (r Row) validate() error {
	if err := r.Image.Validate(); err != nil {
		return err
	}
	if r.Campaign == 0 || r.Tier < Curated || r.Tier > Allow ||
		(r.Tier == Allow) != (r.Expires == 0) || r.Image.Quality < fingerprint.MinQuality {
		return errors.New("invalid campaign, tier, expiry or quality")
	}
	return nil
}

func compare(a, b Row) int {
	return bytes.Compare(a.Image.SHA256[:], b.Image.SHA256[:])
}

// Encode sorts its own copy to keep the caller's source order intact.
func Encode(snapshot uint64, rows []Row) ([]byte, error) {
	if snapshot == 0 || snapshot > MaxVersion || len(rows) > MaxRows {
		return nil, errors.New("invalid snapshot number or row count")
	}
	rows = slices.Clone(rows)
	slices.SortFunc(rows, compare)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	var header [HeaderSize]byte
	copy(header[:], Magic)
	binary.BigEndian.PutUint64(header[8:], snapshot)
	binary.BigEndian.PutUint32(header[16:], uint32(len(rows)))
	binary.BigEndian.PutUint32(header[20:], RowSize)
	if _, err := zw.Write(header[:]); err != nil {
		return nil, err
	}
	if err := WriteRows(zw, rows); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteRows emits the uncompressed table to a local consumer. Input must
// already be in strict SHA-256 order.
func WriteRows(w io.Writer, rows []Row) error {
	var record [RowSize]byte
	for i, row := range rows {
		if err := row.validate(); err != nil {
			return fmt.Errorf("row %d: %w", i, err)
		}
		if i > 0 && compare(rows[i-1], row) >= 0 {
			return errors.New("duplicate or unordered SHA-256")
		}
		copy(record[:32], row.Image.SHA256[:])
		copy(record[32:64], row.Image.PDQ[:])
		binary.BigEndian.PutUint32(record[64:], row.Campaign)
		binary.BigEndian.PutUint16(record[68:], row.Image.Width)
		binary.BigEndian.PutUint16(record[70:], row.Image.Height)
		record[72], record[73] = byte(row.Tier), row.Image.Quality
		binary.BigEndian.PutUint32(record[76:], row.Expires)
		if _, err := w.Write(record[:]); err != nil {
			return err
		}
	}
	return nil
}

// Decode requires an exact match to the signed manifest, a complete gzip
// checksum and no trailing members, padding or unrecognized flags.
func Decode(data []byte, snapshot uint64, count int) ([]Row, error) {
	if snapshot == 0 || snapshot > MaxVersion || count < 0 || count > MaxRows || len(data) > MaxCompressed {
		return nil, errors.New("invalid snapshot parameters")
	}
	src := bytes.NewReader(data)
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	zr.Multistream(false)
	var header [HeaderSize]byte
	if _, err := io.ReadFull(zr, header[:]); err != nil || string(header[:8]) != Magic ||
		binary.BigEndian.Uint64(header[8:]) != snapshot ||
		binary.BigEndian.Uint32(header[16:]) != uint32(count) ||
		binary.BigEndian.Uint32(header[20:]) != RowSize {
		return nil, errors.New("invalid snapshot header")
	}
	rows := make([]Row, count)
	var raw [RowSize]byte
	for i := range rows {
		if _, err := io.ReadFull(zr, raw[:]); err != nil {
			return nil, err
		}
		r := &rows[i]
		r.Image.Version = fingerprint.Version
		copy(r.Image.SHA256[:], raw[:32])
		copy(r.Image.PDQ[:], raw[32:64])
		r.Campaign = binary.BigEndian.Uint32(raw[64:])
		r.Image.Width = binary.BigEndian.Uint16(raw[68:])
		r.Image.Height = binary.BigEndian.Uint16(raw[70:])
		r.Tier, r.Image.Quality = Tier(raw[72]), raw[73]
		r.Expires = binary.BigEndian.Uint32(raw[76:])
		if raw[74] != 0 || raw[75] != 0 || r.validate() != nil || i > 0 && compare(rows[i-1], *r) >= 0 {
			return nil, fmt.Errorf("invalid or unordered row %d", i)
		}
	}
	if n, err := zr.Read(raw[:1]); n != 0 || err != io.EOF || src.Len() != 0 {
		return nil, errors.New("corrupt or trailing snapshot data")
	}
	return rows, nil
}
