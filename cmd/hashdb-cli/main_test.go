package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"aead.dev/minisign"
	"github.com/KLHA829/scam-image-hashdb/internal/registry"
	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
	"github.com/KLHA829/scam-image-hashdb/pkg/release"
)

var testTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func testClock() time.Time { return testTime }

type onRead func([]byte) (int, error)

func (r onRead) Read(buf []byte) (int, error) { return r(buf) }

func write(t *testing.T, filename string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func command(t *testing.T, in []byte, args ...string) []byte {
	t.Helper()
	var out, diag bytes.Buffer
	if err := run(t.Context(), args, bytes.NewReader(in), &out, &diag, testClock); err != nil {
		t.Fatalf("%s: %v %s", args[0], err, diag.String())
	}
	return out.Bytes()
}

func TestFromZeroToRevoked(t *testing.T) {
	base := t.TempDir()
	rec := filepath.Join(base, "records")
	dist := filepath.Join(base, "dist")
	store := filepath.Join(base, "store")
	key := filepath.Join(base, "release.pub")
	write(t, filepath.Join(rec, "sources.json"), []byte(`[{"id":"test","evidence":"https://example.org/alert","rights":"owned","terms":"https://example.org/terms"}]`))
	write(t, filepath.Join(rec, "campaigns.json"), []byte(`[{"id":"demo","source":"test","category":"investment.stock","first_seen":"2026-12-20","last_seen":"2026-12-20"}]`))
	write(t, filepath.Join(rec, "tombstones.jsonl"), nil)
	pixels := image.NewNRGBA(image.Rect(0, 0, 381, 211))
	for y := range 211 {
		for x := range 381 {
			i := pixels.PixOffset(x, y)
			copy(pixels.Pix[i:], []byte{byte(3*x + 5*y), byte(x*y + 7*y), byte(x ^ (11 * y)), 255})
		}
	}
	var img bytes.Buffer
	if err := png.Encode(&img, pixels); err != nil {
		t.Fatal(err)
	}
	fp := command(t, img.Bytes(), "hash", "-")
	if !bytes.Contains(fp, []byte("aae8ff4890cafb4892e89f4895e8df04ba40d0f9fa41d0c9be43d0edda4cd0ec")) {
		t.Fatal(string(fp))
	}
	cand := filepath.Join(base, "private.candidate.json")
	write(t, cand, []byte(`{"label":"reported_scam","image":`+strings.TrimSpace(string(fp))+`}`))
	proposal := command(t, nil, "propose", "-candidate", cand, "-campaign", "demo", "-asset", "sample", "-reviewed", "-records", rec)
	var row registry.Record
	if err := json.Unmarshal(proposal, &row); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(rec, row.Path()), proposal)
	command(t, nil, "validate", "-records", rec)
	command(t, nil, "compile", "-records", rec, "-at", testTime.Format(time.RFC3339), "-snapshot", "1", "-out", dist)
	pub, priv, err := minisign.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	text, err := pub.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	write(t, key, text)
	sign := func(file string) {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		write(t, file+".minisig", minisign.Sign(priv, body))
	}
	sign(filepath.Join(dist, "manifest.json"))
	sign(filepath.Join(dist, "revocations.json"))
	command(t, nil, "verify", "-source", dist, "-key", key)
	command(t, nil, "sync", "-source", dist, "-key", key, "-store", store)
	got := command(t, img.Bytes(), "match", "-key", key, "-store", store)
	if !bytes.Contains(got, []byte("exact_verified")) {
		t.Fatal(string(got))
	}
	export := command(t, nil, "export", "-key", key, "-store", store)
	header, table, ok := bytes.Cut(export, []byte{'\n'})
	if !ok || !bytes.Contains(header, []byte(`"count":1`)) || len(table) != pack.RowSize || !bytes.Equal(table[:32], row.Image.SHA256[:]) {
		t.Fatal("invalid export")
	}
	tomb := command(t, nil, "revoke", "-records", rec, "-scope", "asset", "-target", "sample", "-reason", "false_positive")
	write(t, filepath.Join(rec, "tombstones.jsonl"), tomb)
	ctrl := filepath.Join(base, "control")
	command(t, nil, "control", "-records", rec, "-revision", "2", "-at", testTime.Format(time.RFC3339), "-out", ctrl)
	sign(filepath.Join(ctrl, "revocations.json"))
	pending := func(onInput func(), want error) {
		t.Helper()
		reader := bytes.NewReader(img.Bytes())
		var out bytes.Buffer
		in := onRead(func(p []byte) (int, error) {
			if reader.Len() == img.Len() {
				onInput()
			}
			return reader.Read(p)
		})
		err := run(t.Context(), []string{"match", "-key", key, "-store", store}, in, &out, io.Discard, testClock)
		if !errors.Is(err, want) || want != nil && out.Len() != 0 || want == nil && !bytes.Contains(out.Bytes(), []byte("no_match")) {
			t.Fatalf("stale result after waiting on input: %s, %v", out.String(), err)
		}
	}
	pending(func() {
		command(t, nil, "sync", "-source", ctrl, "-control-only", "-key", key, "-store", store)
	}, nil)
	got = command(t, img.Bytes(), "match", "-key", key, "-store", store)
	if !bytes.Contains(got, []byte("no_match")) {
		t.Fatal("revoked record still matched")
	}
	off := filepath.Join(base, "off")
	command(t, nil, "control", "-records", rec, "-revision", "3", "-disable", "-at", testTime.Format(time.RFC3339), "-out", off)
	sign(filepath.Join(off, "revocations.json"))
	pending(func() {
		command(t, nil, "sync", "-source", off, "-control-only", "-key", key, "-store", store)
	}, release.ErrDisabled)
}

func TestSubmissionIsExplicitAndMinimal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.candidate.json")
	item := candidate{Label: "reported_scam", Image: fingerprint.Image{Version: fingerprint.Version,
		SHA256: fingerprint.Digest{8}, PDQ: fingerprint.Digest{7}, Quality: 80, Width: 320, Height: 240}}
	body, _ := json.Marshal(item)
	write(t, path, body)
	var out, diag bytes.Buffer
	var posts int
	call := func(args ...string) error {
		out.Reset()
		diag.Reset()
		return submit(t.Context(), flag.NewFlagSet("submit", flag.ContinueOnError),
			append([]string{"-candidate", path}, args...), &out, &diag, func(_ context.Context, data []byte, _ io.Writer) error {
				posts++
				if !bytes.Equal(data, body) {
					t.Fatal("unexpected public content")
				}
				return nil
			})
	}
	if err := call(); err != nil || posts != 0 || !bytes.Equal(bytes.TrimSpace(out.Bytes()), body) {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`-confirm-public ([0-9a-f]{16})`).FindStringSubmatch(diag.String())
	if len(code) != 2 {
		t.Fatal("no preview confirmation")
	}
	if err := call("-confirm-public", "yes"); err == nil || posts != 0 {
		t.Fatal("weak confirmation")
	}
	if err := call("-confirm-public", code[1]); err != nil || posts != 1 {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(body), "reported_scam", "benign", 1),
		strings.Replace(string(body), `"label":`, `"chat":"SECRET","label":`, 1),
		strings.Replace(string(body), `"image":`, `"image":null,"image":`, 1),
		strings.Replace(string(body), `"quality":80`, `"quality":49`, 1),
		strings.Repeat("x", 1025),
	} {
		write(t, path, []byte(bad))
		if err := call("-confirm-public", code[1]); err == nil || posts != 1 {
			t.Fatal("invalid or changed candidate posted")
		}
	}
}

func TestInvalidInputs(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {"hash", "one", "two"}, {"hash", "private-name.png"}, {"hash", "-"}, {"sync"}, {"match", "-key", "missing"}, {"version", "extra"}} {
		err := run(t.Context(), args, strings.NewReader("not a picture"), io.Discard, io.Discard, testClock)
		if err == nil || strings.Contains(err.Error(), "private-name") {
			t.Fatal(args, err)
		}
	}
}
