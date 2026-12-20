// Package release builds and verifies immutable public snapshots and an
// independently versioned revocation channel. The signing key never enters
// this package or a client installation.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"aead.dev/minisign"
	"github.com/KLHA829/scam-image-hashdb/internal/strictjson"
	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
)

const (
	Schema       = 1
	Lifetime     = 30 * 24 * time.Hour
	MaxMetadata  = 20 << 20
	MaxSignature = 4096
)

var (
	ErrDisabled = errors.New("image matching disabled by publisher")
	ErrStale    = errors.New("expired or future-dated release")
	ErrRollback = errors.New("version rollback or conflicting revision")
	ErrFloor    = errors.New("snapshot below required floor")
	ErrRecovery = errors.New("recovery requires a full update with a floor above the disabled snapshot")
)

type Manifest struct {
	Schema      int                `json:"schema"`
	Format      string             `json:"format"`
	Fingerprint string             `json:"fingerprint"`
	Snapshot    uint64             `json:"snapshot"`
	Created     int64              `json:"created"`
	Count       int                `json:"count"`
	SHA256      fingerprint.Digest `json:"sha256"`
}

func (m Manifest) File() string { return fmt.Sprintf("hashdb-v%d.bin.gz", m.Snapshot) }

// Control is cumulative. It can invalidate an old database even if the client
// cannot download a new pack. Floor and revision must never decrease.
type Control struct {
	Schema   int                  `json:"schema"`
	Revision uint64               `json:"revision"`
	Issued   int64                `json:"issued"`
	Floor    uint64               `json:"snapshot_floor"`
	Disabled bool                 `json:"disable_image_matching"`
	Revoked  []fingerprint.Digest `json:"revoked_sha256"`
}

func versionOK(n uint64) bool { return n > 0 && n <= pack.MaxVersion }

func (m Manifest) validate() error {
	if m.Schema != Schema || m.Format != pack.Magic || m.Fingerprint != fingerprint.Version ||
		!versionOK(m.Snapshot) || m.Created <= 0 || m.Created > 253402300799 ||
		m.Count <= 0 || m.Count > pack.MaxRows || m.SHA256 == (fingerprint.Digest{}) {
		return errors.New("invalid manifest or incompatible client")
	}
	return nil
}

func (c Control) validate() error {
	if c.Schema != Schema || !versionOK(c.Revision) || !versionOK(c.Floor) ||
		c.Issued <= 0 || c.Issued > 253402300799 || c.Revoked == nil || len(c.Revoked) > pack.MaxRows {
		return errors.New("invalid revocation list")
	}
	for i, d := range c.Revoked {
		if d == (fingerprint.Digest{}) || i > 0 && bytes.Compare(c.Revoked[i-1][:], d[:]) >= 0 {
			return errors.New("invalid, duplicate or unsorted revoked digest")
		}
	}
	return nil
}

func fresh(issued int64, now time.Time) bool {
	return issued <= now.Unix() && now.Unix() < issued+int64(Lifetime/time.Second)
}

func NewManifest(snapshot uint64, created time.Time, rows []pack.Row) (Manifest, []byte, error) {
	var m Manifest
	if !slices.ContainsFunc(rows, func(r pack.Row) bool { return r.Tier != pack.Allow && r.Expires > pack.Day(created) }) {
		return m, nil, errors.New("refusing to publish a snapshot without active positive entries")
	}
	data, err := pack.Encode(snapshot, rows)
	if err != nil {
		return m, nil, err
	}
	m = Manifest{Schema: Schema, Format: pack.Magic, Fingerprint: fingerprint.Version, Snapshot: snapshot,
		Created: created.Unix(), Count: len(rows), SHA256: sha256.Sum256(data)}
	return m, data, m.validate()
}

func NewControl(revision, floor uint64, issued time.Time, disabled bool, revoked []fingerprint.Digest) (Control, error) {
	c := Control{Schema: Schema, Revision: revision, Floor: floor, Issued: issued.Unix(), Disabled: disabled,
		Revoked: append([]fingerprint.Digest{}, revoked...)}
	slices.SortFunc(c.Revoked, func(a, b fingerprint.Digest) int { return bytes.Compare(a[:], b[:]) })
	return c, c.validate()
}

// Document preserves the original signed bytes (including their final newline).
type Document struct {
	Body      []byte `json:"body"`
	Signature []byte `json:"signature"`
}

func (d Document) verify(key minisign.PublicKey, dst any) error {
	if len(d.Body) == 0 || len(d.Body) > MaxMetadata || len(d.Signature) > MaxSignature ||
		!minisign.Verify(key, d.Body, d.Signature) {
		return errors.New("invalid minisign signature")
	}
	return strictjson.Decode(bytes.TrimSuffix(d.Body, []byte("\n")), dst)
}

// State is the atomic installation pointer. The immutable blob's name is
// derived only from the signed SHA-256, never from an untrusted URL or path.
type State struct {
	Manifest *Document `json:"manifest"`
	Control  Document  `json:"control"`
}

type verified struct {
	manifest Manifest
	control  Control
}

func (s State) authenticate(key minisign.PublicKey) (verified, error) {
	var v verified
	if err := s.Control.verify(key, &v.control); err != nil {
		return v, err
	}
	if err := v.control.validate(); err != nil {
		return v, err
	}
	if s.Manifest != nil {
		if err := s.Manifest.verify(key, &v.manifest); err != nil {
			return v, err
		}
		if err := v.manifest.validate(); err != nil {
			return v, err
		}
	}
	return v, nil
}

type Database struct {
	Manifest   Manifest
	Revision   uint64
	ValidUntil int64
	Rows       []pack.Row
}

func (v verified) usable(now time.Time) error {
	if v.control.Disabled {
		return ErrDisabled
	}
	if v.manifest.Snapshot < v.control.Floor {
		return ErrFloor
	}
	if !fresh(v.control.Issued, now) || !fresh(v.manifest.Created, now) {
		return ErrStale
	}
	return nil
}

func (v verified) decode(data []byte) (Database, error) {
	m := v.manifest
	if len(data) > pack.MaxCompressed || sha256.Sum256(data) != m.SHA256 {
		return Database{}, errors.New("snapshot digest mismatch")
	}
	rows, err := pack.Decode(data, m.Snapshot, m.Count)
	if err != nil {
		return Database{}, err
	}
	revoked := make(map[fingerprint.Digest]bool, len(v.control.Revoked))
	for _, sha := range v.control.Revoked {
		revoked[sha] = true
	}
	rows = slices.DeleteFunc(rows, func(r pack.Row) bool { return revoked[r.Image.SHA256] })
	return Database{Manifest: m, Revision: v.control.Revision, Rows: rows,
		ValidUntil: min(m.Created, v.control.Issued) + int64(Lifetime/time.Second)}, nil
}

// Verify checks a complete release before publication or offline use.
func Verify(key minisign.PublicKey, s State, data []byte, now time.Time) (Database, error) {
	v, err := s.authenticate(key)
	if err != nil {
		return Database{}, err
	}
	if err := v.usable(now); err != nil {
		return Database{}, err
	}
	return v.decode(data)
}

func JSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
