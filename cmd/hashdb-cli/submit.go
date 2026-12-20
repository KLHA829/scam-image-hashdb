package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/KLHA829/scam-image-hashdb/internal/strictjson"
	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
)

const destination = "github.com/KLHA829/scam-image-hashdb"

// This is the entire bot-to-maintainer contract. Do not append chat metadata,
// free text, file names, paths, account identifiers or timestamps.
type candidate struct {
	Label string            `json:"label"`
	Image fingerprint.Image `json:"image"`
}

func readCandidate(name string) (candidate, error) {
	var item candidate
	f, err := os.Open(name)
	if err != nil {
		return item, errors.New("cannot open candidate")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(data) > 1024 || strictjson.Decode(bytes.TrimSuffix(data, []byte("\n")), &item) != nil ||
		(item.Label != "reported_scam" && item.Label != "benign") || item.Image.Validate() != nil ||
		item.Image.Quality < fingerprint.MinQuality {
		return candidate{}, errors.New("invalid, noncanonical or low-quality candidate")
	}
	return item, nil
}

type publisher func(context.Context, []byte, io.Writer) error

func submit(ctx context.Context, f *flag.FlagSet, args []string, out, diag io.Writer, post publisher) error {
	file := f.String("candidate", "", "one locally reviewed bot candidate")
	confirm := f.String("confirm-public", "", "confirmation code from preview; publishes to a PUBLIC GitHub issue")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	item, err := readCandidate(*file)
	if err != nil {
		return err
	}
	body, err := json.Marshal(item)
	if err != nil {
		return err
	}
	// Bind the confirmation to all fields, including the label.
	code := fmt.Sprintf("%x", sha256.Sum256(body))[:16]
	if *confirm == "" {
		fmt.Fprintf(diag, "Preview only. Public destination: %s/issues\n", destination)
		fmt.Fprintln(diag, "Fingerprints can identify known images. Your GitHub login and submission time will be public.")
		fmt.Fprintf(diag, "Only for authorized, non-personal samples. After verification, rerun with -confirm-public %s\n", code)
		_, err = fmt.Fprintln(out, string(body))
		return err
	}
	if *confirm != code {
		return errors.New("confirmation does not match this candidate; preview again")
	}
	return post(ctx, body, out)
}

func postIssue(ctx context.Context, body []byte, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "issue", "create", "--repo", destination,
		"--title", "[Candidate] Review one unverified image fingerprint", "--body-file", "-")
	cmd.Stdin = bytes.NewReader(body)
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return errors.New("submission not confirmed; check existing issues and GitHub CLI authentication before retrying")
	}
	return nil
}
