// Package registry validates the public, human-reviewed source of truth.
package registry

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"time"

	"github.com/KLHA829/scam-image-hashdb/internal/strictjson"
	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
)

type Source struct {
	ID       string `json:"id"`
	Evidence string `json:"evidence"`
	Rights   string `json:"rights"`
	Terms    string `json:"terms"`
}

type Campaign struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	Category  string `json:"category"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
}

// Each JSONL row describes one actual file, not one algorithm. This keeps
// its SHA-256 and PDQ together across publication, expiry and revocation.
type Record struct {
	Campaign string            `json:"campaign"`
	Asset    string            `json:"asset"`
	Variant  string            `json:"variant"`
	Tier     string            `json:"tier"`
	Added    string            `json:"added"`
	Expires  string            `json:"expires,omitempty"`
	Image    fingerprint.Image `json:"image"`
}

type Tombstone struct {
	Scope  string `json:"scope"`
	Target string `json:"target"`
	Reason string `json:"reason"`
	Date   string `json:"date"`
}

type Catalog struct {
	Sources    []Source
	Campaigns  []Campaign
	Records    []Record
	Tombstones []Tombstone
}

type Snapshot struct {
	Rows           []pack.Row
	Revoked        []fingerprint.Digest
	Expired        int
	NearDuplicates int
}

var (
	errRecordLimit = errors.New("source record limit exceeded")
	id             = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,47}$`)
	shard          = regexp.MustCompile(`^(scam|allow)/([0-9a-f]{2})\.jsonl$`)
	scamCategories = []string{
		"impersonation.gov", "impersonation.bank", "impersonation.courier",
		"investment.crypto", "investment.stock", "investment.fake_app",
		"job.task", "job.part_time", "prize.voucher", "prize.lottery",
		"romance", "medical.miracle_cure", "celebrity.fake_ad", "payment.fake_qr",
	}
	allowCategories = []string{"greeting.elder", "official.notice", "bank.ui", "anti_scam.warning", "merchant.legit"}
)

// Read rejects unexpected files inside records/, not just unexpected fields.
func Read(root fs.FS) (Catalog, error) {
	var c Catalog
	for _, item := range []struct {
		name string
		dst  any
	}{
		{"sources.json", &c.Sources}, {"campaigns.json", &c.Campaigns},
	} {
		data, err := fs.ReadFile(root, item.name)
		if err != nil {
			return c, err
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, data); err != nil {
			return c, fmt.Errorf("%s: %w", item.name, err)
		}
		if err := strictjson.Decode(compact.Bytes(), item.dst); err != nil {
			return c, fmt.Errorf("%s: %w", item.name, err)
		}
	}
	if c.Sources == nil || c.Campaigns == nil {
		return c, errors.New("expected arrays for sources and campaigns")
	}
	if err := lines(root, "tombstones.jsonl", func(line []byte) error {
		var t Tombstone
		if err := strictjson.Decode(line, &t); err != nil {
			return err
		}
		c.Tombstones = append(c.Tombstones, t)
		return nil
	}); err != nil {
		return c, err
	}
	err := fs.WalkDir(root, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name == "." || name == "allow" || name == "scam" {
				return nil
			}
			return fmt.Errorf("unexpected records directory %s", name)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("not a regular file: %s", name)
		}
		switch name {
		case "sources.json", "campaigns.json", "tombstones.jsonl":
			return nil
		}
		m := shard.FindStringSubmatch(name)
		if m == nil {
			return fmt.Errorf("unexpected records file %s", name)
		}
		var last string
		return lines(root, name, func(line []byte) error {
			var r Record
			if err := strictjson.Decode(line, &r); err != nil {
				return err
			}
			sum := r.Image.SHA256.String()
			if (m[1] == "allow") != (r.Tier == "allow") || m[2] != sum[:2] || sum <= last {
				return errors.New("wrong list, shard or SHA-256 sort order")
			}
			last = sum
			if len(c.Records) >= pack.MaxRows {
				return errRecordLimit
			}
			c.Records = append(c.Records, r)
			return nil
		})
	})
	return c, err
}

func lines(root fs.FS, name string, fn func([]byte) error) error {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for n := 1; s.Scan(); n++ {
		if err := fn(s.Bytes()); err != nil {
			return fmt.Errorf("%s:%d: %w", name, n, err)
		}
	}
	return s.Err()
}

func publicURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.Port() == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && len(raw) <= 512
}

func validDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil && s >= "1970-01-01"
}

func (c Catalog) validateMetadata(asOf string) (map[string]uint32, error) {
	sources := make(map[string]bool)
	last := ""
	for _, s := range c.Sources {
		if !id.MatchString(s.ID) || s.ID <= last || !publicURL(s.Evidence) || !publicURL(s.Terms) ||
			!slices.Contains([]string{"permission", "owned", "open-license", "cc0"}, s.Rights) {
			return nil, errors.New("invalid or unsorted source; check HTTPS evidence and rights")
		}
		sources[s.ID] = true
		last = s.ID
	}
	indices := make(map[string]uint32)
	last = ""
	for i, g := range c.Campaigns {
		if !id.MatchString(g.ID) || g.ID <= last || !sources[g.Source] ||
			(!slices.Contains(scamCategories, g.Category) && !slices.Contains(allowCategories, g.Category)) ||
			!validDate(g.FirstSeen) || !validDate(g.LastSeen) || g.FirstSeen > g.LastSeen || g.LastSeen > asOf {
			return nil, errors.New("unknown source, invalid or unsorted campaign")
		}
		indices[g.ID] = uint32(i + 1)
		last = g.ID
	}
	return indices, nil
}

func (r Record) row(g Campaign, index uint32, asOf string) (pack.Row, error) {
	row := pack.Row{Image: r.Image, Campaign: index}
	if !id.MatchString(r.Asset) || !slices.Contains([]string{"original", "wa_delivered", "wa_forwarded"}, r.Variant) ||
		r.Image.Validate() != nil || r.Image.Quality < fingerprint.MinQuality || !validDate(r.Added) ||
		r.Added > asOf || r.Added < g.FirstSeen || (r.Tier == "allow") != slices.Contains(allowCategories, g.Category) {
		return row, errors.New("invalid asset, variant, category, date or image")
	}
	days := 365
	switch r.Tier {
	case "allow":
		if r.Expires != "" {
			return row, errors.New("allow entries do not expire")
		}
		row.Tier = pack.Allow
		return row, nil
	case "curated":
		row.Tier = pack.Curated
	case "feed":
		row.Tier = pack.Feed
		days = 180
	default:
		return row, errors.New("unknown tier")
	}
	added, _ := time.Parse(time.DateOnly, r.Added)
	expires, err := time.Parse(time.DateOnly, r.Expires)
	if err != nil || !expires.After(added) || expires.After(added.AddDate(0, 0, days)) {
		return row, fmt.Errorf("expiry must be 1–%d days after review", days)
	}
	row.Expires = pack.Day(expires)
	return row, nil
}

func (t Tombstone) Validate() error {
	if !validDate(t.Date) || !slices.Contains([]string{"false_positive", "legal", "superseded", "withdrawn"}, t.Reason) {
		return errors.New("invalid revocation date or reason")
	}
	switch t.Scope {
	case "campaign", "asset":
		if id.MatchString(t.Target) {
			return nil
		}
	case "sha256":
		var d fingerprint.Digest
		return d.UnmarshalText([]byte(t.Target))
	}
	return errors.New("invalid revocation scope or target")
}

func (c Catalog) Build(now time.Time) (Snapshot, error) {
	asOf := now.UTC().Format(time.DateOnly)
	var out Snapshot
	if len(c.Records) > pack.MaxRows {
		return out, errRecordLimit
	}
	indices, err := c.validateMetadata(asOf)
	if err != nil {
		return out, err
	}
	targets := map[string]bool{}
	for _, t := range c.Tombstones {
		key := t.Scope + ":" + t.Target
		if _, duplicate := targets[key]; duplicate || t.Validate() != nil || t.Date > asOf {
			return out, errors.New("invalid, future or duplicate revocation")
		}
		targets[key] = false
	}
	seen := map[fingerprint.Digest]bool{}
	assets := map[string]string{}
	for i, r := range c.Records {
		idx := indices[r.Campaign]
		if idx == 0 || seen[r.Image.SHA256] || assets[r.Asset] != "" && assets[r.Asset] != r.Campaign {
			return out, fmt.Errorf("record %d: unknown campaign, duplicate SHA-256 or conflicting asset", i+1)
		}
		assets[r.Asset] = r.Campaign
		seen[r.Image.SHA256] = true
		row, err := r.row(c.Campaigns[idx-1], idx, asOf)
		if err != nil {
			return out, fmt.Errorf("record %d: %w", i+1, err)
		}
		revoked := false
		for _, key := range []string{"sha256:" + r.Image.SHA256.String(), "campaign:" + r.Campaign, "asset:" + r.Asset} {
			if _, ok := targets[key]; ok {
				targets[key] = true
				revoked = true
			}
		}
		switch {
		case revoked:
			out.Revoked = append(out.Revoked, r.Image.SHA256)
		case row.Expires != 0 && row.Expires <= pack.Day(now):
			out.Expired++
		default:
			out.Rows = append(out.Rows, row)
		}
	}
	for target, found := range targets {
		if !found {
			return out, fmt.Errorf("revocation target not found: %s", target)
		}
	}
	slices.SortFunc(out.Revoked, func(a, b fingerprint.Digest) int { return bytes.Compare(a[:], b[:]) })
	err = out.checkDistances()
	return out, err
}

func (s *Snapshot) checkDistances() error {
	var allow []fingerprint.Digest
	byCampaign := make(map[uint32][]fingerprint.Digest)
	for _, r := range s.Rows {
		if r.Tier == pack.Allow {
			allow = append(allow, r.Image.PDQ)
		}
	}
	for _, r := range s.Rows {
		if r.Tier == pack.Allow {
			continue
		}
		for _, d := range allow {
			if fingerprint.Distance(d, r.Image.PDQ) <= pack.AdmissionDistance {
				return errors.New("scam candidate too close to a suppression entry")
			}
		}
		for _, d := range byCampaign[r.Campaign] {
			if fingerprint.Distance(d, r.Image.PDQ) <= 8 {
				s.NearDuplicates++
				break
			}
		}
		byCampaign[r.Campaign] = append(byCampaign[r.Campaign], r.Image.PDQ)
	}
	return nil
}

func (r Record) Path() string {
	list := "scam"
	if r.Tier == "allow" {
		list = "allow"
	}
	return path.Join(list, hex.EncodeToString(r.Image.SHA256[:1])+".jsonl")
}

// CheckHistory makes a deletion explicit: retire a row with a tombstone
// instead of silently removing it from an incremental consumer's view.
func (c Catalog) CheckHistory(previous Catalog) error {
	if len(c.Tombstones) < len(previous.Tombstones) || !slices.Equal(c.Tombstones[:len(previous.Tombstones)], previous.Tombstones) {
		return errors.New("revocation history must be append-only")
	}
	current := map[fingerprint.Digest]Record{}
	for _, r := range c.Records {
		current[r.Image.SHA256] = r
	}
	for _, r := range previous.Records {
		n, ok := current[r.Image.SHA256]
		if !ok || n.Asset != r.Asset || n.Campaign != r.Campaign || n.Image != r.Image || n.Variant != r.Variant ||
			(n.Tier == "allow") != (r.Tier == "allow") || n.Added < r.Added {
			return errors.New("historical image removed or rewritten; append a tombstone instead")
		}
		if (n.Expires > r.Expires || r.Tier == "feed" && n.Tier == "curated") && n.Added == r.Added {
			return errors.New("expiry extension or promotion requires a later review date")
		}
	}
	return nil
}
