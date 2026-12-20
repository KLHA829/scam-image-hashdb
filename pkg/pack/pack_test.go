package pack

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
)

var date = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func sample(id byte, d int, tier Tier) Row {
	img := fingerprint.Image{Version: fingerprint.Version, SHA256: fingerprint.Digest{id}, Width: 320, Height: 240, Quality: 70}
	for i := range d {
		img.PDQ[i/8] |= 1 << (i % 8)
	}
	r := Row{Image: img, Tier: tier, Campaign: uint32(id), Expires: Day(date) + 1}
	if tier == Allow {
		r.Expires = 0
	}
	return r
}

func TestPack(t *testing.T) {
	first, last := sample(1, 1, Curated), sample(2, 200, Allow)
	raw, err := Encode(123, []Row{last, first})
	if err != nil {
		t.Fatal(err)
	}
	ordered := []Row{first, last}
	again, err := Encode(123, ordered)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("non-deterministic pack", err)
	}
	got, err := Decode(raw, 123, 2)
	if err != nil || !slices.Equal(got, ordered) {
		t.Fatal(got, err)
	}
	if _, err = Encode(1, []Row{first, first}); err == nil {
		t.Fatal("duplicate")
	}
	for _, p := range []struct {
		data     []byte
		snapshot uint64
		count    int
	}{
		{raw, 124, 2}, {raw, 123, 1}, {raw, 123, 3}, {raw, 123, MaxRows + 1}, {raw, 0, 2},
		{raw[:len(raw)-1], 123, 2}, {append(slices.Clone(raw), 0), 123, 2}, {append(slices.Clone(raw), raw...), 123, 2},
	} {
		if _, err := Decode(p.data, p.snapshot, p.count); err == nil {
			t.Errorf("accepted invalid pack: %d/%d", p.snapshot, p.count)
		}
	}
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 23, HeaderSize + 74, HeaderSize + 73, HeaderSize + 72, HeaderSize + 68, HeaderSize} {
		changed := slices.Clone(body)
		changed[offset] = 255
		var compressed bytes.Buffer
		w := gzip.NewWriter(&compressed)
		w.Write(changed)
		w.Close()
		if _, err := Decode(compressed.Bytes(), 123, 2); err == nil {
			t.Errorf("accepted changed byte %d", offset)
		}
	}
}

func TestMatchBoundaries(t *testing.T) {
	query := sample(99, 0, Curated).Image
	exact := sample(99, 0, Curated)
	scam := sample(1, 15, Curated)
	other := sample(2, 22, Curated)
	same := other
	same.Campaign = scam.Campaign
	expired := exact
	expired.Expires = Day(date)
	for _, tt := range []struct {
		name, status string
		rows         []Row
	}{
		{"exact", "exact_verified", []Row{exact}}, {"expired", "no_match", []Row{expired}},
		{"suppress exact", "abstain", []Row{exact, sample(4, 28, Allow)}},
		{"suppress high", "abstain", []Row{sample(4, 28, Allow), scam}},
		{"outside suppression", "high", []Row{sample(4, 29, Allow), scam}},
		{"conflicting", "abstain", []Row{scam, other}},
		{"tie", "abstain", []Row{scam, sample(2, 15, Feed)}},
		{"same campaign", "high", []Row{same, scam}},
		{"margin", "high", []Row{sample(2, 23, Feed), scam}},
		{"high", "high", []Row{scam}},
		{"near", "near", []Row{sample(1, 16, Feed)}},
		{"near boundary", "near", []Row{sample(1, 24, Curated)}},
		{"miss", "no_match", []Row{sample(1, 25, Feed)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Match(tt.rows, query, date); got.Status != tt.status {
				t.Fatal(got)
			}
		})
	}
	query.Width = 352
	if Match([]Row{scam}, query, date).Status != "high" {
		t.Fatal("exact aspect boundary")
	}
	query.Width++
	if Match([]Row{scam}, query, date).Status != "near" {
		t.Fatal("aspect guard")
	}
	query.Quality = 49
	if Match([]Row{scam}, query, date).Status != "low_quality" {
		t.Fatal("quality guard")
	}
	if Match([]Row{exact}, query, date).Status != "exact_verified" {
		t.Fatal("exact")
	}
	query.Version = "unknown"
	if Match([]Row{exact}, query, date).Status != "unavailable" {
		t.Fatal("version")
	}
}

func BenchmarkMatch100k(b *testing.B) {
	rows := make([]Row, 100000)
	for i := range rows {
		rows[i] = sample(1, 120, Curated)
		binary.BigEndian.PutUint32(rows[i].Image.SHA256[:4], uint32(i+1))
	}
	q := sample(99, 0, Curated).Image
	for b.Loop() {
		if Match(rows, q, date).Status != "no_match" {
			b.Fatal("unexpected match")
		}
	}
}

func FuzzDecode(f *testing.F) {
	valid, _ := Encode(1, []Row{sample(1, 10, Curated)})
	f.Add(valid)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			return
		}
		if rows, err := Decode(data, 1, 1); err == nil {
			if len(rows) != 1 || rows[0].validate() != nil {
				t.Fatal("invalid row")
			}
		}
	})
}
