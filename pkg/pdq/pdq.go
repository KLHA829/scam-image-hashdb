// Adapted from Meta ThreatExchange PDQ.
// Copyright (c) Meta Platforms, Inc. and affiliates. See LICENSE.

// Package pdq computes 256-bit PDQ perceptual image fingerprints.
package pdq

import (
	"errors"
	"image"
	"slices"
)

// Hash returns the original-orientation PDQ fingerprint and its quality (0–100).
// The caller supplies an opaque, already oriented RGB image with both dimensions
// in [160, 4096]. Use hex.EncodeToString(digest[:]) for the reference text form.
func Hash(img *image.NRGBA) (digest [32]byte, quality int, err error) {
	if img == nil {
		return digest, 0, errors.New("pdq: nil image")
	}
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if img.Rect.Empty() || w < 160 || h < 160 || w > 4096 || h > 4096 {
		return digest, 0, errors.New("pdq: dimensions must be between 160 and 4096 pixels")
	}
	// Check the final row by division so a malformed stride cannot overflow.
	if img.Stride < 4*w || img.Stride > (len(img.Pix)-4*w)/(h-1) {
		return digest, 0, errors.New("pdq: invalid NRGBA pixel layout")
	}
	if !img.Opaque() {
		return digest, 0, errors.New("pdq: image must be opaque")
	}

	samples := downsample(img)
	return fingerprint(&samples), imageQuality(&samples), nil
}

const resizeSide = 512

func downsample(img *image.NRGBA) (samples [64][64]float32) {
	// The C++ file hasher first resizes both axes with nearest-neighbor
	// sampling if either exceeds 512. Fold that step into luma conversion.
	srcW, srcH := img.Rect.Dx(), img.Rect.Dy()
	w, h := srcW, srcH
	if w > resizeSide || h > resizeSide {
		w, h = resizeSide, resizeSide
	}
	luma := make([]float32, w*h)
	for y := range h {
		row := img.Pix[(y*srcH/h)*img.Stride:]
		for x := range w {
			i := 4 * (x * srcW / w)
			// Explicit product rounding here and in the DCT prevents fused
			// multiply-add instructions from changing near-median bits.
			r := float32(0.299 * float32(row[i]))
			g := float32(0.587 * float32(row[i+1]))
			b := float32(0.114 * float32(row[i+2]))
			luma[y*w+x] = r + g + b
		}
	}

	// Two horizontal/vertical box passes approximate a tent filter.
	for range 2 {
		for y := range h {
			boxFilter(luma[y*w:], w, 1)
		}
		for x := range w {
			boxFilter(luma[x:], h, w)
		}
	}
	// Take the center of each of the 64×64 cells.
	for y := range samples {
		row := (2*y + 1) * h / 128
		for x := range samples[y] {
			col := (2*x + 1) * w / 128
			samples[y][x] = luma[row*w+col]
		}
	}
	return samples
}

// boxFilter blurs one row or column in place using one line of scratch space.
func boxFilter(line []float32, length, stride int) {
	var src [resizeSide]float32
	for i := range length {
		src[i] = line[i*stride]
	}

	// Round up to half a cell per pass. Even windows extend one extra
	// sample to the right. Add before subtracting to match float32 rounding.
	window := (length + 127) / 128
	radius := window / 2
	var sum float32
	count := 0
	for right := range length + radius {
		if right < length {
			sum += src[right]
			count++
		}
		if right >= window {
			sum -= src[right-window]
			count--
		}
		if right >= radius {
			line[(right-radius)*stride] = sum / float32(count)
		}
	}
}

func imageQuality(samples *[64][64]float32) int {
	// PDQ quantizes each adjacent gradient before accumulating it.
	gradient := func(a, b float32) int {
		d := int((a - b) * 100 / 255)
		return max(d, -d)
	}
	total := 0
	for i := range 64 {
		for j := range 63 {
			total += gradient(samples[i][j], samples[i][j+1])
			total += gradient(samples[j][i], samples[j+1][i])
		}
	}
	return min(total/90, 100)
}

// PDQ keeps frequencies 1 through 16 on each axis, omitting the DC terms.
var basis = func() [16][64]float32 {
	// Pin the first quarter of the cosine wave to avoid platform-dependent
	// math.Cos results. For k = 0..64, round float32(sqrt(2/64)) * cos(kπ/128)
	// to float32, then reflect the quarter wave to recover all 1024 weights.
	quarter := [...]float32{
		0.176776692, 0.17672345, 0.176563755, 0.176297709,
		0.175925463, 0.175447255, 0.174863353, 0.17417413,
		0.173379973, 0.172481388, 0.171478912, 0.170373142,
		0.169164747, 0.167854458, 0.16644305, 0.164931387,
		0.163320363, 0.161610976, 0.15980424, 0.157901242,
		0.155903131, 0.153811097, 0.151626423, 0.14935042,
		0.146984443, 0.144529939, 0.141988367, 0.139361277,
		0.136650234, 0.133856878, 0.130982891, 0.128030002,
		0.125, 0.121894695, 0.118715972, 0.115465738,
		0.112145945, 0.108758606, 0.105305754, 0.101789467,
		0.0982118696, 0.0945751071, 0.0908813849, 0.0871329084,
		0.0833319575, 0.0794808045, 0.0755817741, 0.0716372207,
		0.0676495135, 0.0636210516, 0.0595542751, 0.0554516204,
		0.0513155647, 0.0471486002, 0.0429532342, 0.0387319922,
		0.0344874226, 0.0302220769, 0.0259385277, 0.0216393545,
		0.0173271466, 0.0130045004, 0.00867402088, 0.00433831709,
		0,
	}
	var d [16][64]float32
	for i := range d {
		for j := range d[i] {
			k := (i + 1) * (2*j + 1) % 256
			if k > 128 {
				k = 256 - k
			}
			if k > 64 {
				d[i][j] = -quarter[128-k]
			} else {
				d[i][j] = quarter[k]
			}
		}
	}
	return d
}()

func fingerprint(samples *[64][64]float32) (digest [32]byte) {
	// Compute D * samples * transpose(D) one row at a time.
	var coeffs [256]float32
	for i := range basis {
		var row [64]float32
		for k, weight := range basis[i] {
			for x := range row {
				row[x] += float32(weight * samples[k][x])
			}
		}
		for j := range basis {
			var sum float32
			for k, weight := range basis[j] {
				sum += float32(weight * row[k])
			}
			coeffs[i*16+j] = sum
		}
	}

	ordered := coeffs
	slices.Sort(ordered[:])
	median := ordered[127] // Lower median, with ties unset.
	for i, value := range coeffs {
		if value > median {
			// Reference text prints the most significant byte first.
			digest[31-i/8] |= 1 << (i % 8)
		}
	}
	return digest
}
