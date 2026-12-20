package release

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"aead.dev/minisign"
	"github.com/KLHA829/scam-image-hashdb/internal/strictjson"
	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
)

// Store is a private directory owned by the operator, not a checkout or a
// remote trust root. Its state file doubles as the version high-water mark.
type Store struct {
	Dir string
	Key minisign.PublicKey
}

func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".incoming-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func (s Store) statePath() string      { return filepath.Join(s.Dir, "state.json") }
func (s Store) blob(m Manifest) string { return filepath.Join(s.Dir, m.SHA256.String()+".bin.gz") }

func (s Store) read() (State, verified, error) {
	var state State
	data, err := readLocal(s.statePath(), 3*MaxMetadata)
	if err != nil {
		return state, verified{}, err
	}
	if err = strictjson.Decode(bytes.TrimSuffix(data, []byte("\n")), &state); err != nil {
		return state, verified{}, fmt.Errorf("invalid local state: %w", err)
	}
	v, err := state.authenticate(s.Key)
	return state, v, err
}

func (s Store) save(state State) error {
	data, err := JSON(state)
	if err != nil {
		return err
	}
	return atomicWrite(s.statePath(), data)
}

// Load never performs a network operation, and always verifies the signed
// metadata and the actual on-disk bytes, even immediately after an update.
func (s Store) Load(now time.Time) (Database, error) {
	_, v, err := s.read()
	if err != nil {
		return Database{}, err
	}
	if err := v.usable(now); err != nil {
		return Database{}, err
	}
	data, err := readLocal(s.blob(v.manifest), pack.MaxCompressed)
	if err != nil {
		return Database{}, err
	}
	return v.decode(data)
}

// Match rejects a result if a sync replaced the signed state while the
// snapshot was being decoded or searched. Row expiry changes at UTC midnight.
func (s Store) Match(img fingerprint.Image, clock func() time.Time) (pack.Result, error) {
	db, err := s.Load(clock())
	if err != nil {
		return pack.Result{}, err
	}
	at := clock()
	result := pack.Match(db.Rows, img, at)
	_, current, err := s.read()
	if err != nil {
		return pack.Result{}, err
	}
	now := clock()
	if err := current.usable(now); err != nil {
		return pack.Result{}, err
	}
	if current.manifest != db.Manifest || current.control.Revision != db.Revision || pack.Day(now) != pack.Day(at) {
		return pack.Result{}, errors.New("snapshot or date changed during matching; retry")
	}
	return result, nil
}

func checkControl(old, next Control) error {
	if next.Revision < old.Revision || next.Issued < old.Issued || next.Floor < old.Floor ||
		next.Revision == old.Revision && (next.Issued != old.Issued || next.Floor != old.Floor ||
			next.Disabled != old.Disabled || !slices.Equal(next.Revoked, old.Revoked)) {
		return ErrRollback
	}
	for _, d := range old.Revoked {
		if _, ok := slices.BinarySearchFunc(next.Revoked, d, compareDigest); !ok {
			return ErrRollback
		}
	}
	return nil
}

func compareDigest(a, b fingerprint.Digest) int { return bytes.Compare(a[:], b[:]) }

// Sync installs control first, so a broken/missing full pack cannot prevent
// an emergency shutdown. A nil full source fetches only revocations.
func (s Store) Sync(ctx context.Context, control Source, full *Source, now time.Time) error {
	if s.Dir == "" {
		return errors.New("missing store directory")
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	lock := filepath.Join(s.Dir, ".sync-lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("cannot acquire sync lock: %w", err)
	}
	defer os.Remove(lock)
	state, old, err := s.read()
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	state.Control, err = control.document(ctx, "revocations.json")
	if err != nil {
		return err
	}
	v, err := state.authenticate(s.Key)
	if err != nil {
		return err
	}
	if !fresh(v.control.Issued, now) {
		return ErrStale
	}
	if err := checkControl(old.control, v.control); err != nil {
		return err
	}
	// A recovery is not an ordinary control update. Keep the signed shutdown
	// in place until the replacement snapshot has been installed successfully.
	recovering := old.control.Disabled && !v.control.Disabled
	if recovering && (full == nil || v.control.Floor <= old.manifest.Snapshot) {
		return ErrRecovery
	}
	if !recovering && v.control.Revision != old.control.Revision {
		if err := s.save(state); err != nil {
			return err
		}
	}
	if full == nil || v.control.Disabled {
		return nil
	}
	manifest, err := full.document(ctx, "manifest.json")
	if err != nil {
		return err
	}
	state.Manifest = &manifest
	v, err = state.authenticate(s.Key)
	if err != nil {
		return err
	}
	if err := v.usable(now); err != nil {
		return err
	}
	if recovering && v.manifest.Created < old.control.Issued {
		return ErrRecovery
	}
	if v.manifest.Snapshot < old.manifest.Snapshot || v.manifest.Created < old.manifest.Created ||
		v.manifest.Snapshot == old.manifest.Snapshot && v.manifest != old.manifest {
		return ErrRollback
	}
	data, err := full.get(ctx, v.manifest.File(), pack.MaxCompressed)
	if err != nil {
		return err
	}
	if _, err := v.decode(data); err != nil {
		return err
	}
	if err := atomicWrite(s.blob(v.manifest), data); err != nil {
		return err
	}
	if err := s.save(state); err != nil {
		return err
	}
	if old.manifest.Snapshot != 0 && old.manifest.SHA256 != v.manifest.SHA256 {
		// Readers racing this cleanup fail closed and retry the new state.
		_ = os.Remove(s.blob(old.manifest))
	}
	return nil
}
