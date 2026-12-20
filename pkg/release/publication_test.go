package release

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
)

func (f *testFeed) tag(t *testing.T, root, name string) {
	t.Helper()
	f.source.Location = filepath.Join(root, name)
	if err := os.MkdirAll(f.source.Location, 0700); err != nil {
		t.Fatal(err)
	}
}

func TestPublicationHighWaterMarks(t *testing.T) {
	f := newFeed(t)
	history := t.TempDir()
	candidate := f.source
	check := func(snapshot, revision uint64, disabled bool, want error) {
		t.Helper()
		p := Publication{snapshot, revision, disabled}
		if err := p.Check(t.Context(), f.Key, candidate, history, now); !errors.Is(err, want) {
			t.Fatalf("%+v: got %v, want %v", p, err, want)
		}
	}
	f.control(t, 9, 7, false)
	f.publish(t, 7)
	check(7, 9, false, nil)
	if err := (Publication{Revision: 9}).Check(t.Context(), f.Key, candidate, history, now); err == nil {
		t.Fatal("control before bootstrap")
	}
	f.tag(t, history, "db-v7")
	f.control(t, 9, 7, false)
	f.publish(t, 7)
	f.tag(t, history, "control-v1")
	f.control(t, 9, 7, false)
	f.source = candidate
	for _, v := range []struct{ snapshot, revision, floor uint64 }{
		{6, 8, 6}, {6, 10, 6}, {7, 10, 7}, {8, 9, 7}, {8, 10, 6},
	} {
		f.control(t, v.revision, v.floor, false)
		f.publish(t, v.snapshot)
		check(v.snapshot, v.revision, false, ErrRollback)
	}
	c := f.control(t, 10, 7, false)
	c.Issued--
	f.sign(t, "revocations.json", c)
	check(0, 10, false, ErrRollback)
	f.control(t, 10, 7, true)
	check(0, 10, true, nil)
	withdrawn := fingerprint.Digest{99}
	f.tag(t, history, "control-r10")
	f.control(t, 10, 7, true, withdrawn)
	f.source = candidate
	f.control(t, 11, 8, false, withdrawn)
	f.publish(t, 8)
	p := Publication{Snapshot: 8, Revision: 11}
	if err := p.Check(t.Context(), f.Key, candidate, history, now); err == nil {
		t.Fatal("silently ignored stale alias after failed publication")
	}
	f.tag(t, history, "control-v1")
	f.control(t, 10, 7, true, withdrawn)
	f.source = candidate
	check(8, 11, false, nil)
	check(0, 11, false, ErrRecovery)
	f.control(t, 11, 7, false, withdrawn)
	check(8, 11, false, ErrRecovery)
	f.control(t, 11, 8, false)
	check(8, 11, false, ErrRollback)
	f.control(t, 11, 8, false, withdrawn)
	for _, mismatch := range []Publication{{9, 11, false}, {8, 12, false}, {8, 11, true}} {
		if err := mismatch.Check(t.Context(), f.Key, candidate, history, now); err == nil {
			t.Fatalf("signed data did not match dispatch: %+v", mismatch)
		}
	}
	f.write(t, "hashdb-v8.bin.gz", []byte("corrupt"))
	if err := p.Check(t.Context(), f.Key, candidate, history, now); err == nil {
		t.Fatal("failed to recheck staged pack")
	}
}

func TestPublicationAfterLongPause(t *testing.T) {
	f := newFeed(t)
	candidate := f.source
	history := t.TempDir()
	f.tag(t, history, "control-r9")
	f.control(t, 9, 3, true)
	f.tag(t, history, "db-v7")
	f.control(t, 10, 7, false)
	f.publish(t, 7)
	f.tag(t, history, "control-v1")
	f.control(t, 10, 7, false)
	f.source = candidate
	later := now.Add(Lifetime + time.Hour)
	c := f.control(t, 11, 7, false)
	c.Issued = later.Unix()
	f.sign(t, "revocations.json", c)
	p := Publication{Revision: 11}
	if err := p.Check(t.Context(), f.Key, candidate, history, later); err != nil {
		t.Fatal("expired history should still allow a refresh", err)
	}
	f.tag(t, history, "db-v7")
	f.write(t, "manifest.json.minisig", []byte("corrupt"))
	if err := p.Check(t.Context(), f.Key, candidate, history, later); err == nil {
		t.Fatal("accepted unauthenticated publication history")
	}
}
