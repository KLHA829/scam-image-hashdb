// Package fingerprint computes versioned identifiers without retaining the file,
// its location, embedded metadata or decoded pixels.
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/bits"

	"github.com/KLHA829/scam-image-hashdb/pkg/canonical"
	"github.com/KLHA829/scam-image-hashdb/pkg/pdq"
)

const (
	Version    = "sha256+pdq256-v1/" + canonical.Version
	MinQuality = 50
)

// Digest is serialized in reference byte order as 64 lowercase hexadecimal characters.
type Digest [32]byte

func (d Digest) String() string { return hex.EncodeToString(d[:]) }

func (d Digest) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

func (d *Digest) UnmarshalText(text []byte) error {
	var decoded Digest
	if len(text) != hex.EncodedLen(len(decoded)) {
		return errors.New("expected a 256-bit digest")
	}
	if _, err := hex.Decode(decoded[:], text); err != nil || decoded.String() != string(text) {
		return errors.New("expected lowercase hexadecimal digest")
	}
	*d = decoded
	return nil
}

// Distance is the Hamming distance between perceptual hashes, not SHA-256 digests.
func Distance(a, b Digest) int {
	n := 0
	for i := range a {
		n += bits.OnesCount8(a[i] ^ b[i])
	}
	return n
}

type Image struct {
	Version string `json:"version"`
	SHA256  Digest `json:"sha256"`
	PDQ     Digest `json:"pdq"`
	Quality uint8  `json:"quality"`
	Width   uint16 `json:"width"`
	Height  uint16 `json:"height"`
}

func (img Image) Validate() error {
	if img.Version != Version || img.SHA256 == (Digest{}) || img.Quality > 100 ||
		img.Width < 160 || img.Height < 160 || img.Width > 4096 || img.Height > 4096 {
		return errors.New("invalid image fingerprint or unsupported version")
	}
	return nil
}

// Hash reads at most MaxBytes+1 bytes. SHA-256 covers the original file,
// whereas PDQ covers the entire decoded, oriented image.
func Hash(r io.Reader) (Image, error) {
	data, err := io.ReadAll(io.LimitReader(r, canonical.MaxBytes+1))
	if err != nil {
		return Image{}, errors.New("cannot read image")
	}
	if len(data) > canonical.MaxBytes {
		return Image{}, canonical.ErrOverBudget
	}
	pixels, err := canonical.Decode(data)
	if err != nil {
		return Image{}, err
	}
	digest, quality, err := pdq.Hash(pixels)
	if err != nil || quality < 0 || quality > 100 {
		return Image{}, errors.New("PDQ calculation failed")
	}
	img := Image{
		Version: Version, SHA256: sha256.Sum256(data), PDQ: digest, Quality: uint8(quality),
		Width: uint16(pixels.Bounds().Dx()), Height: uint16(pixels.Bounds().Dy()),
	}
	return img, img.Validate()
}
