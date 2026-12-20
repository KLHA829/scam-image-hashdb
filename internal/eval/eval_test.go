package eval

import (
	"testing"
	"time"

	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
)

func TestEvaluationDetectsBenignRegression(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fp, err := hash(generate("receipt", 12), 0)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Run([]pack.Row{{Tier: pack.Curated, Campaign: 1, Image: fp, Expires: pack.Day(now) + 1}}, now)
	if err == nil || report.Benign != 550 || len(report.FalsePositives) == 0 || report.Variants != 72 || report.HighOrExact < 24 {
		t.Fatal(report, err)
	}
}
