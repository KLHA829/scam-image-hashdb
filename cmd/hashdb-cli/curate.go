package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/KLHA829/scam-image-hashdb/internal/eval"
	"github.com/KLHA829/scam-image-hashdb/internal/registry"
	"github.com/KLHA829/scam-image-hashdb/pkg/release"
)

func curate(f *flag.FlagSet, args []string, out, diag io.Writer, now time.Time) error {
	records := f.String("records", "records", "registry root")
	var at, base, dir, candidate string
	var snapshot, revision, floor uint64
	var disabled, reviewed bool
	var revoke registry.Tombstone
	var row registry.Record
	switch f.Name() {
	case "validate":
		f.StringVar(&base, "previous", "", "previous records directory for append-only history checks")
	case "compile", "control":
		f.StringVar(&dir, "out", "dist", "new or empty output directory")
		f.StringVar(&at, "at", "", "fixed UTC release timestamp (RFC3339, required)")
		f.Uint64Var(&floor, "floor", 1, "minimum accepted snapshot")
		f.Uint64Var(&revision, "revision", 0, "monotonic revocation revision (defaults to snapshot)")
		if f.Name() == "compile" {
			f.Uint64Var(&snapshot, "snapshot", 0, "monotonic database version")
		} else {
			f.BoolVar(&disabled, "disable", false, "disable image matching globally")
		}
	case "revoke":
		f.StringVar(&revoke.Scope, "scope", "", "sha256, asset or campaign")
		f.StringVar(&revoke.Target, "target", "", "digest or registered ID")
		f.StringVar(&revoke.Reason, "reason", "", "false_positive, legal, superseded or withdrawn")
	case "propose":
		f.StringVar(&candidate, "candidate", "", "one private candidate JSON file")
		f.StringVar(&row.Campaign, "campaign", "", "registered campaign ID")
		f.StringVar(&row.Asset, "asset", "", "opaque asset ID")
		f.StringVar(&row.Variant, "variant", "wa_forwarded", "original, wa_delivered or wa_forwarded")
		f.BoolVar(&reviewed, "reviewed", false, "confirm rights, provenance and absence of personal data")
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	c, err := readCatalog(*records)
	if err != nil {
		return err
	}
	switch f.Name() {
	case "compile", "control":
		now, err = time.Parse(time.RFC3339, at)
		if err != nil || now.Location() != time.UTC || now.Nanosecond() != 0 {
			return errors.New("use -at YYYY-MM-DDTHH:MM:SSZ")
		}
	case "revoke":
		revoke.Date = now.Format(time.DateOnly)
		c.Tombstones = append(c.Tombstones, revoke)
	case "propose":
		if !reviewed {
			return errors.New("manual review required: verify evidence, rights and privacy first")
		}
		item, err := readCandidate(candidate)
		if err != nil {
			return err
		}
		row.Image = item.Image
		row.Added = now.Format(time.DateOnly)
		row.Tier = "allow"
		if item.Label == "reported_scam" {
			row.Tier = "curated"
			row.Expires = now.AddDate(0, 0, 365).Format(time.DateOnly)
		}
		c.Records = append(c.Records, row)
	}
	if base != "" {
		previous, err := readCatalog(base)
		if err != nil {
			return err
		}
		if err := c.CheckHistory(previous); err != nil {
			return err
		}
	}
	s, err := c.Build(now)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	switch f.Name() {
	case "validate":
		return enc.Encode(map[string]int{"active": len(s.Rows), "expired": s.Expired, "revoked": len(s.Revoked), "near_duplicates": s.NearDuplicates})
	case "revoke":
		return enc.Encode(revoke)
	case "propose":
		if slices.Contains(s.Revoked, row.Image.SHA256) {
			return errors.New("proposal targets revoked data")
		}
		fmt.Fprintln(diag, "review and insert in SHA-256 order:", row.Path())
		return enc.Encode(row)
	case "eval":
		report, err := eval.Run(s.Rows, now)
		if printErr := enc.Encode(report); printErr != nil {
			return printErr
		}
		return err
	}
	if revision == 0 {
		revision = snapshot
	}
	control, err := release.NewControl(revision, floor, now, disabled, s.Revoked)
	if err != nil {
		return err
	}
	assets := map[string][]byte{}
	assets["revocations.json"], err = release.JSON(control)
	if err != nil {
		return err
	}
	if f.Name() == "compile" {
		if floor > snapshot {
			return errors.New("snapshot below floor")
		}
		m, blob, err := release.NewManifest(snapshot, now, s.Rows)
		if err != nil {
			return err
		}
		assets[m.File()] = blob
		assets["manifest.json"], err = release.JSON(m)
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("output directory must be empty")
	}
	for name, data := range assets {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return err
		}
	}
	return nil
}
