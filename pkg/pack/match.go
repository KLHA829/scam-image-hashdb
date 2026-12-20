package pack

import (
	"time"

	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
)

// These are versioned shadow evaluation defaults, not calibrated alert thresholds.
const (
	HighDistance      = 15
	NearDistance      = 24
	SuppressDistance  = 28
	AdmissionDistance = 40
	AmbiguityMargin   = 8
)

type Result struct {
	Status   string `json:"status"`
	Tier     string `json:"tier,omitempty"`
	Distance *int   `json:"distance,omitempty"`
}

func Day(t time.Time) uint32 { return uint32(t.UTC().Unix() / 86400) }

func similarShape(a, b fingerprint.Image) bool {
	x := int64(a.Width) * int64(b.Height)
	y := int64(b.Width) * int64(a.Height)
	// Symmetric 10% tolerance without platform-dependent floating point rounding.
	return max(x, y)*10 <= min(x, y)*11
}

func result(status string, tier Tier, d int) Result {
	name := "curated"
	if tier == Feed {
		name = "feed"
	}
	return Result{Status: status, Tier: name, Distance: &d}
}

// Match is the reference oracle for consumers. Rows must be verified, with
// revoked entries already removed. A suppression hit overrides even an exact
// positive. Multiple variants within one campaign do not create ambiguity.
func Match(rows []Row, q fingerprint.Image, now time.Time) Result {
	if q.Validate() != nil || now.Unix() < 0 {
		return Result{Status: "unavailable"}
	}
	today := Day(now)
	best, second := 257, 257
	var closest Row
	var exact Tier
	for _, row := range rows {
		if row.Tier == Allow {
			if q.SHA256 == row.Image.SHA256 || fingerprint.Distance(q.PDQ, row.Image.PDQ) <= SuppressDistance {
				return Result{Status: "abstain"}
			}
			continue
		}
		if today >= row.Expires {
			continue
		}
		if row.Image.SHA256 == q.SHA256 {
			exact = row.Tier
		}
		d := fingerprint.Distance(q.PDQ, row.Image.PDQ)
		if d < best {
			if row.Campaign != closest.Campaign {
				second = best
			}
			best, closest = d, row
		} else if row.Campaign != closest.Campaign {
			second = min(second, d)
		}
	}
	switch {
	case exact != 0:
		return result("exact_verified", exact, 0)
	case q.Quality < fingerprint.MinQuality:
		return Result{Status: "low_quality"}
	case best > NearDistance:
		return Result{Status: "no_match"}
	case second-best < AmbiguityMargin:
		return Result{Status: "abstain"}
	case best > HighDistance || !similarShape(q, closest.Image):
		return result("near", closest.Tier, best)
	default:
		return result("high", closest.Tier, best)
	}
}
