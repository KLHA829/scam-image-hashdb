package eval

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"slices"
	"time"

	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
	"golang.org/x/image/draw"
)

type Report struct {
	Benign         int         `json:"synthetic_benign"`
	FalsePositives []string    `json:"false_positives"`
	LowQuality     int         `json:"low_quality"`
	Variants       int         `json:"synthetic_variants"`
	HighOrExact    int         `json:"high_or_exact"`
	DistanceHits   map[int]int `json:"raw_distance_hits"`
}

func hash(img image.Image, jpegQuality int) (fingerprint.Image, error) {
	var buf bytes.Buffer
	var err error
	if jpegQuality == 0 {
		err = (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&buf, img)
	} else {
		err = jpeg.Encode(&buf, img, &jpeg.Options{Quality: jpegQuality})
	}
	if err != nil {
		return fingerprint.Image{}, err
	}
	return fingerprint.Hash(&buf)
}

func mutations(img *image.NRGBA) []image.Image {
	resized := image.NewNRGBA(image.Rect(0, 0, 208, 166))
	draw.BiLinear.Scale(resized, resized.Bounds(), img, img.Bounds(), draw.Src, nil)
	cropped := img.SubImage(image.Rect(16, 12, 304, 244))
	border := image.NewNRGBA(image.Rect(0, 0, 352, 280))
	draw.Draw(border, image.Rect(16, 12, 336, 268), img, image.Point{}, draw.Src)
	changed := image.NewNRGBA(img.Bounds())
	copy(changed.Pix, img.Pix)
	draw.Draw(changed, image.Rect(236, 170, 306, 240), image.White, image.Point{}, draw.Src)
	return []image.Image{img, img, resized, cropped, border, changed}
}

func positive(r pack.Result) bool { return r.Status == "exact_verified" || r.Status == "high" }

// Run checks both real registry rows and an isolated synthetic index, so
// bootstrapping an empty public database cannot yield a vacuous passing test.
func Run(rows []pack.Row, now time.Time) (Report, error) {
	report := Report{FalsePositives: []string{}, DistanceHits: map[int]int{10: 0, 15: 0, 20: 0, 24: 0, 31: 0}}
	var synthetic []pack.Row
	for i := range 12 {
		img := generate("synthetic", i)
		fp, err := hash(img, 0)
		if err != nil {
			return report, err
		}
		if fp.Quality < fingerprint.MinQuality {
			return report, fmt.Errorf("synthetic sample %d fails quality gate", i)
		}
		row := pack.Row{Image: fp, Campaign: uint32(i + 1), Tier: pack.Curated, Expires: pack.Day(now) + 1}
		synthetic = append(synthetic, row)
		if pack.Match([]pack.Row{row}, fp, now).Status != "exact_verified" {
			return report, errors.New("exact positive control failed")
		}
		for j, variant := range mutations(img) {
			q, err := hash(variant, 70+10*(j%2))
			if err != nil {
				return report, err
			}
			report.Variants++
			d := fingerprint.Distance(q.PDQ, fp.PDQ)
			for threshold := range report.DistanceHits {
				if d <= threshold {
					report.DistanceHits[threshold]++
				}
			}
			hit := positive(pack.Match([]pack.Row{row}, q, now))
			if hit {
				report.HighOrExact++
			}
			if j < 2 && !hit {
				return report, fmt.Errorf("JPEG control %d/%d missed (distance=%d)", i, j, d)
			}
		}
	}
	// Test the candidate list without its allowlist as well: suppressing
	// mistakes must not make an unsafe new admission look harmless.
	positives := slices.DeleteFunc(slices.Clone(rows), func(row pack.Row) bool { return row.Tier == pack.Allow })
	for _, group := range []struct {
		kind  string
		count int
	}{{"greeting", 200}, {"receipt", 150}, {"notice", 100}, {"sparse", 100}} {
		for i := range group.count {
			q, err := hash(generate(group.kind, i), 0)
			if err != nil {
				return report, err
			}
			report.Benign++
			if q.Quality < fingerprint.MinQuality {
				report.LowQuality++
			}
			if positive(pack.Match(positives, q, now)) || positive(pack.Match(synthetic, q, now)) {
				report.FalsePositives = append(report.FalsePositives, fmt.Sprintf("%s-%d", group.kind, i))
			}
		}
	}
	if len(report.FalsePositives) > 0 {
		return report, errors.New("synthetic benign regression")
	}
	return report, nil
}
