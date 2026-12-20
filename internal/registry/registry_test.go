package registry

import (
	"encoding/json"
	"testing"
	"testing/fstest"
	"time"

	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
)

var today = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func fixture() Catalog {
	s := Source{"src", "https://example.org/advisory", "permission", "https://example.org/terms"}
	g := Campaign{"cc", "src", "investment.stock", "2026-12-01", "2026-12-10"}
	r := Record{"cc", "aa", "original", "curated", "2026-12-15", "2027-12-15",
		fingerprint.Image{Version: fingerprint.Version, SHA256: fingerprint.Digest{0xa1}, Quality: 50, Width: 320, Height: 240}}
	return Catalog{Sources: []Source{s}, Campaigns: []Campaign{g}, Records: []Record{r}}
}

func TestRead(t *testing.T) {
	c := fixture()
	asJSON := func(v any) *fstest.MapFile {
		data, _ := json.Marshal(v)
		return &fstest.MapFile{Data: append(data, '\n')}
	}
	root := fstest.MapFS{"sources.json": asJSON(c.Sources), "campaigns.json": asJSON(c.Campaigns),
		"tombstones.jsonl": {}, "scam/a1.jsonl": asJSON(c.Records[0])}
	got, err := Read(root)
	if err != nil || len(got.Records) != 1 || got.Records[0] != c.Records[0] {
		t.Fatal(got, err)
	}
	for _, name := range []string{"scam/bb.jsonl", "allow/a1.jsonl", "photo.png", "scam/ff/ff.jsonl"} {
		root[name] = asJSON(c.Records[0])
		if _, err := Read(root); err == nil {
			t.Errorf("accepted %s", name)
		}
		delete(root, name)
	}
	for _, line := range []string{`{"campaign":"cc","chat":"PRIVATE"}`, `{"campaign":"cc","campaign":"cc"}`, `null`, ``} {
		root["scam/a1.jsonl"] = &fstest.MapFile{Data: []byte(line + "\n")}
		if _, err := Read(root); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestValidate(t *testing.T) {
	for name, change := range map[string]func(*Catalog){
		"query":             func(c *Catalog) { c.Sources[0].Evidence += "?id=4" },
		"unlicensed":        func(c *Catalog) { c.Sources[0].Rights = "internet" },
		"category":          func(c *Catalog) { c.Campaigns[0].Category = "bank.ui" },
		"future":            func(c *Catalog) { c.Campaigns[0].LastSeen = "2027-01-01" },
		"expiry":            func(c *Catalog) { c.Records[0].Expires = "2027-12-16" },
		"feed ttl":          func(c *Catalog) { c.Records[0].Tier = "feed" },
		"quality":           func(c *Catalog) { c.Records[0].Image.Quality = 49 },
		"duplicate":         func(c *Catalog) { c.Records = append(c.Records, c.Records[0]) },
		"unknown campaign":  func(c *Catalog) { c.Records[0].Campaign = "missing" },
		"orphan revocation": func(c *Catalog) { c.Tombstones = []Tombstone{{"campaign", "xx", "withdrawn", "2026-12-20"}} },
	} {
		t.Run(name, func(t *testing.T) {
			c := fixture()
			change(&c)
			if _, err := c.Build(today); err == nil {
				t.Fatal("accepted invalid registry")
			}
		})
	}
	c := fixture()
	s, err := c.Build(today)
	if err != nil || len(s.Rows) != 1 {
		t.Fatal(s, err)
	}
	s, err = c.Build(today.AddDate(1, 0, 0))
	if err != nil || s.Expired != 1 || len(s.Rows) != 0 {
		t.Fatal(s, err)
	}
}

func TestCollisionAndRevocations(t *testing.T) {
	c := fixture()
	c.Campaigns = append(c.Campaigns, Campaign{"dd", "src", "official.notice", "2026-12-01", "2026-12-10"})
	r := c.Records[0]
	r.Image.SHA256[0]++
	r.Campaign = "dd"
	r.Asset = "bb"
	r.Tier = "allow"
	r.Expires = ""
	for i := range 5 {
		r.Image.PDQ[i] = 255
	}
	c.Records = append(c.Records, r)
	if _, err := c.Build(today); err == nil {
		t.Fatal("distance 40 admitted")
	}
	c.Records[1].Image.PDQ[5] = 1
	if _, err := c.Build(today); err != nil {
		t.Fatal(err)
	}
	for _, tomb := range []Tombstone{
		{"campaign", "cc", "false_positive", "2026-12-19"},
		{"asset", "aa", "legal", "2026-12-19"},
		{"sha256", c.Records[0].Image.SHA256.String(), "withdrawn", "2026-12-19"},
	} {
		c.Tombstones = []Tombstone{tomb}
		s, err := c.Build(today)
		if err != nil || len(s.Rows) != 1 || len(s.Revoked) != 1 || s.Revoked[0] != c.Records[0].Image.SHA256 {
			t.Fatal(s, err)
		}
		if err := fixture().CheckHistory(c); err == nil {
			t.Fatal("revocation removed")
		}
	}
}

func TestProposalUsesSourceLimitBeforeFiltering(t *testing.T) {
	c := fixture()
	c.Records = make([]Record, pack.MaxRows+1)
	if _, err := c.Build(today); err != errRecordLimit {
		t.Fatalf("proposal did not respect source capacity: %v", err)
	}
}

func TestRenewalAndPromotionRequireNewReview(t *testing.T) {
	old := fixture()
	old.Records[0].Tier = "feed"
	old.Records[0].Expires = "2027-01-01"
	for _, tc := range []struct {
		tier, expires string
		needsReview   bool
	}{
		{"feed", "2027-01-01", false},
		{"feed", "2026-12-31", false},
		{"feed", "2027-01-02", true},
		{"curated", "2027-01-01", true},
		{"curated", "2027-12-15", true},
	} {
		next := fixture()
		next.Records[0].Tier, next.Records[0].Expires = tc.tier, tc.expires
		if err := next.CheckHistory(old); (err != nil) != tc.needsReview {
			t.Errorf("%+v: %v", tc, err)
		}
		next.Records[0].Added = "2026-12-16"
		if err := next.CheckHistory(old); err != nil {
			t.Fatal(err)
		}
		if _, err := next.Build(today); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWithdrawalScopeAcrossEncodings(t *testing.T) {
	c := fixture()
	first := c.Records[0]
	another := first
	another.Image.SHA256[0]++
	another.Variant = "wa_delivered"
	c.Records = append(c.Records, another)
	c.Tombstones = []Tombstone{{"sha256", first.Image.SHA256.String(), "withdrawn", "2026-12-19"}}
	s, err := c.Build(today)
	if err != nil || len(s.Revoked) != 1 || pack.Match(s.Rows, first.Image, today).Status != "high" {
		t.Fatal("withdrawal of one encoding should not remove the other", err)
	}
	c.Tombstones[0].Scope, c.Tombstones[0].Target = "asset", first.Asset
	s, err = c.Build(today)
	if err != nil || len(s.Revoked) != 2 || pack.Match(s.Rows, first.Image, today).Status != "no_match" {
		t.Fatal("asset withdrawal must cover both encodings", err)
	}
}
