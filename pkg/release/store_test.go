package release

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aead.dev/minisign"
	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type testFeed struct {
	Store
	source   Source
	key      minisign.PrivateKey
	one, two pack.Row
}

func newFeed(t *testing.T) *testFeed {
	t.Helper()
	pub, priv, err := minisign.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	makeRow := func(id byte) pack.Row {
		return pack.Row{Tier: pack.Curated, Campaign: uint32(id), Expires: pack.Day(now) + 365,
			Image: fingerprint.Image{Version: fingerprint.Version, Width: 200, Height: 240, Quality: 70, SHA256: fingerprint.Digest{id}, PDQ: fingerprint.Digest{id}}}
	}
	return &testFeed{Store: Store{t.TempDir(), pub}, source: Source{t.TempDir()}, key: priv, one: makeRow(1), two: makeRow(2)}
}

func (f *testFeed) write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.source.Location, name), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *testFeed) sign(t *testing.T, name string, doc any) Document {
	t.Helper()
	body, err := JSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	r := minisign.NewReader(bytes.NewReader(body))
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatal(err)
	}
	sig := r.Sign(f.key)
	f.write(t, name, body)
	f.write(t, name+".minisig", sig)
	return Document{body, sig}
}

func (f *testFeed) publish(t *testing.T, version uint64) Manifest {
	t.Helper()
	m, data, err := NewManifest(version, now, []pack.Row{f.two, f.one})
	if err != nil {
		t.Fatal(err)
	}
	f.write(t, m.File(), data)
	f.sign(t, "manifest.json", m)
	return m
}

func (f *testFeed) control(t *testing.T, rev, floor uint64, disable bool, revoked ...fingerprint.Digest) Control {
	t.Helper()
	c, err := NewControl(rev, floor, now, disable, revoked)
	if err != nil {
		t.Fatal(err)
	}
	f.sign(t, "revocations.json", c)
	return c
}

func (f *testFeed) update(t *testing.T) {
	t.Helper()
	if err := f.Sync(t.Context(), f.source, &f.source, now); err != nil {
		t.Fatal(err)
	}
}

func TestInstallAndRevoke(t *testing.T) {
	f := newFeed(t)
	f.control(t, 1, 1, false)
	f.publish(t, 1)
	db, err := f.source.Inspect(t.Context(), f.Key, now)
	if err != nil || len(db.Rows) != 2 {
		t.Fatal(db, err)
	}
	f.update(t)
	f.update(t) // identical signed revisions are idempotent
	f.control(t, 2, 1, false, f.one.Image.SHA256)
	if err := f.Sync(t.Context(), f.source, nil, now); err != nil {
		t.Fatal(err)
	}
	db, err = f.Load(now)
	if err != nil || db.Revision != 2 || len(db.Rows) != 1 || db.Rows[0] != f.two {
		t.Fatal(db, err)
	}
	f.control(t, 3, 1, false)
	if err := f.Sync(t.Context(), f.source, nil, now); !errors.Is(err, ErrRollback) {
		t.Fatal("accepted tombstone removal", err)
	}
	f.control(t, 3, 2, false, f.one.Image.SHA256)
	if err := f.Sync(t.Context(), f.source, &f.source, now); !errors.Is(err, ErrFloor) {
		t.Fatal(err)
	}
	if _, err := f.Load(now); !errors.Is(err, ErrFloor) {
		t.Fatal("old snapshot still active", err)
	}
	f.publish(t, 2)
	f.update(t)
	f.control(t, 4, 2, true, f.one.Image.SHA256)
	f.write(t, "manifest.json", []byte("broken"))
	f.update(t)
	if _, err := f.Load(now); !errors.Is(err, ErrDisabled) {
		t.Fatal("kill switch", err)
	}
	f.control(t, 4, 2, false, f.one.Image.SHA256)
	if err := f.Sync(t.Context(), f.source, nil, now); !errors.Is(err, ErrRollback) {
		t.Fatal(err)
	}
}

func TestRecoveryRequiresSuccessfulReplacement(t *testing.T) {
	f := newFeed(t)
	f.control(t, 9, 6, false)
	f.publish(t, 7)
	f.update(t)
	f.control(t, 10, 6, true)
	f.update(t)
	disabled := func() {
		t.Helper()
		if _, err := f.Load(now); !errors.Is(err, ErrDisabled) {
			t.Fatal("lost shutdown", err)
		}
	}
	f.control(t, 11, 7, false)
	f.publish(t, 8)
	for _, source := range []*Source{nil, &f.source} {
		if err := f.Sync(t.Context(), f.source, source, now); !errors.Is(err, ErrRecovery) {
			t.Fatal("accepted old floor", err)
		}
		disabled()
	}
	f.control(t, 11, 8, false)
	if err := f.Sync(t.Context(), f.source, nil, now); !errors.Is(err, ErrRecovery) {
		t.Fatal("recovered from control alone", err)
	}
	disabled()
	f.write(t, "hashdb-v8.bin.gz", []byte("interrupted"))
	if err := f.Sync(t.Context(), f.source, &f.source, now); err == nil {
		t.Fatal("installed broken recovery")
	}
	disabled()
	f.publish(t, 8)
	f.update(t)
	if db, err := f.Load(now); err != nil || db.Manifest.Snapshot != 8 || db.Revision != 11 {
		t.Fatal("valid recovery did not take effect", err)
	}
}

func TestMatchRechecksStateAndExpiry(t *testing.T) {
	f := newFeed(t)
	f.control(t, 1, 1, false)
	f.publish(t, 1)
	f.update(t)
	for _, change := range []string{"expired", "midnight", "revoked"} {
		t.Run(change, func(t *testing.T) {
			calls := 0
			result, err := f.Match(f.one.Image, func() time.Time {
				calls++
				if calls == 2 && change == "revoked" {
					f.control(t, 2, 1, false, f.one.Image.SHA256)
					f.update(t)
				}
				if calls == 3 {
					switch change {
					case "expired":
						return now.Add(Lifetime)
					case "midnight":
						return now.Add(12 * time.Hour)
					}
				}
				return now
			})
			if err == nil || result.Status != "" || change == "expired" && !errors.Is(err, ErrStale) {
				t.Fatalf("matched stale state: %+v, %v", result, err)
			}
		})
	}
}

func TestRejectUntrustedUpdates(t *testing.T) {
	for _, name := range []string{"manifest.json", "manifest.json.minisig", "hashdb-v3.bin.gz", "revocations.json", "revocations.json.minisig"} {
		t.Run(name, func(t *testing.T) {
			f := newFeed(t)
			f.control(t, 1, 1, false)
			f.publish(t, 2)
			f.update(t)
			f.publish(t, 3)
			f.write(t, name, []byte("not valid"))
			if err := f.Sync(t.Context(), f.source, &f.source, now); err == nil {
				t.Fatal("corrupt release accepted")
			}
			if db, err := f.Load(now); err != nil || db.Manifest.Snapshot != 2 {
				t.Fatal("lost last valid release", err)
			}
		})
	}
}

func TestRejectRollbackAndStaleContent(t *testing.T) {
	f := newFeed(t)
	f.control(t, 7, 1, false)
	m := f.publish(t, 5)
	f.update(t)
	f.publish(t, 3)
	if err := f.Sync(t.Context(), f.source, &f.source, now); !errors.Is(err, ErrRollback) {
		t.Fatal(err)
	}
	f.one.Image.Width++
	f.publish(t, 5)
	if err := f.Sync(t.Context(), f.source, &f.source, now); !errors.Is(err, ErrRollback) {
		t.Fatal(err)
	}
	f.control(t, 6, 1, true)
	if err := f.Sync(t.Context(), f.source, nil, now); !errors.Is(err, ErrRollback) {
		t.Fatal(err)
	}
	for _, ts := range []time.Time{now.Add(Lifetime), now.Add(-time.Second)} {
		if _, err := f.Load(ts); !errors.Is(err, ErrStale) {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(f.blob(m), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Load(now); err == nil {
		t.Fatal("unverified blob")
	}
	if err := os.WriteFile(f.statePath(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(t.Context(), f.source, &f.source, now); err == nil {
		t.Fatal("reset version after corrupt state")
	}
}

func TestMetadataLimits(t *testing.T) {
	f := newFeed(t)
	if _, _, err := NewManifest(1, now, nil); err == nil {
		t.Fatal("empty release")
	}
	if _, err := NewControl(1, 1, now, false, []fingerprint.Digest{{1}, {1}}); err == nil {
		t.Fatal("duplicate")
	}
	for _, bad := range []string{"http://example.org", "https://user@example.org", "https://example.org/?s=q"} {
		if _, err := (Source{bad}).get(context.Background(), "a", 1); err == nil {
			t.Fatal("untrusted source")
		}
	}
	f.write(t, "a", []byte("large"))
	if _, err := f.source.get(t.Context(), "a", 1); err == nil {
		t.Fatal("size limit")
	}
	if err := os.Mkdir(filepath.Join(f.Dir, ".sync-lock"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(t.Context(), f.source, nil, now); err == nil {
		t.Fatal("concurrent update")
	}
}
