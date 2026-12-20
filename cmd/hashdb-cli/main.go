// Command hashdb-cli manages the offline fingerprint registry and signed snapshots.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"aead.dev/minisign"
	"github.com/KLHA829/scam-image-hashdb/internal/registry"
	"github.com/KLHA829/scam-image-hashdb/pkg/canonical"
	"github.com/KLHA829/scam-image-hashdb/pkg/fingerprint"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
	"github.com/KLHA829/scam-image-hashdb/pkg/release"
)

const version = "0.1.0-dev"
const usage = `hashdb-cli — local scam image fingerprints
  hash [FILE|-]                 hash an image (stdin by default)
  submit -candidate FILE        preview a report; never uploads without confirmation
  propose -candidate FILE ...   print one reviewed JSONL row, never edit the database
  validate [-records DIR]       check source data, collisions and expiry
  revoke -scope ... -target ... print an append-only revocation row
  compile -snapshot N -at ...   build reproducible unsigned release assets
  control -revision N -at ...   build only the emergency revocation channel
  verify -key FILE -source DIR  verify a signed release before publication
  check-publication -key FILE -source DIR -history DIR ...   guard a release transition
  sync -key FILE -store DIR -source DIR_OR_HTTPS_PREFIX
  match -key FILE -store DIR [FILE|-]   query the installed database offline
  export -key FILE -store DIR   verified binary stream for the local bot
  eval                          measure synthetic recall and false positives
  version                       print CLI and protocol versions
Run hashdb-cli COMMAND -h for options.`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "hashdb-cli:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, diag io.Writer, clock func() time.Time) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(diag)
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return errors.New("version takes no options")
		}
		_, err := fmt.Fprintln(out, version, pack.Magic, fingerprint.Version)
		return err
	case "hash":
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		img, err := hashInput(f.Args(), in)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(img)
	case "validate", "compile", "revoke", "control", "propose", "eval":
		return curate(f, args[1:], out, diag, clock().UTC())
	case "submit":
		return submit(ctx, f, args[1:], out, diag, postIssue)
	case "sync", "verify", "match", "export", "check-publication":
		return consume(ctx, f, args[1:], in, out, clock)
	default:
		return errors.New("unknown command; run hashdb-cli help")
	}
}

func hashInput(args []string, in io.Reader) (fingerprint.Image, error) {
	if len(args) > 1 {
		return fingerprint.Image{}, errors.New("expected one file or stdin")
	}
	if len(args) == 1 && args[0] != "-" {
		file, err := os.Open(args[0])
		if err != nil {
			return fingerprint.Image{}, errors.New("cannot open image")
		}
		defer file.Close()
		in = file
	}
	img, err := fingerprint.Hash(in)
	switch {
	case err == nil:
		return img, nil
	case errors.Is(err, canonical.ErrOverBudget):
		return img, errors.New("over_budget")
	case errors.Is(err, canonical.ErrUnsupported):
		return img, errors.New("unsupported")
	default:
		return img, errors.New("invalid_image")
	}
}

func consume(ctx context.Context, f *flag.FlagSet, args []string, in io.Reader, out io.Writer, clock func() time.Time) error {
	keyFile := f.String("key", "", "pinned minisign public key file (never supplied by the feed)")
	var dir, source, control, history string
	var publication release.Publication
	var controlOnly bool
	local := f.Name() != "verify" && f.Name() != "check-publication"
	if local {
		f.StringVar(&dir, "store", "", "private installation directory")
	}
	if f.Name() == "sync" || !local {
		f.StringVar(&source, "source", "", "release directory or HTTPS prefix")
	}
	if f.Name() == "check-publication" {
		f.StringVar(&history, "history", "", "downloaded signed publication history, empty directory only for bootstrap")
		f.Uint64Var(&publication.Snapshot, "snapshot", 0, "expected snapshot tag (omit for control only)")
		f.Uint64Var(&publication.Revision, "revision", 0, "expected control revision")
		f.BoolVar(&publication.Disabled, "disable", false, "expect an emergency shutdown")
	}
	if f.Name() == "sync" {
		f.StringVar(&control, "control", "", "separate revocation source; defaults to -source")
		f.BoolVar(&controlOnly, "control-only", false, "apply only revocations")
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.Name() != "match" && f.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	if *keyFile == "" || (local && dir == "") {
		return errors.New("a pinned key and local store are required")
	}
	var img fingerprint.Image
	if f.Name() == "match" {
		// Input may block on stdin. Don't pin the key, store or time before it arrives.
		var err error
		img, err = hashInput(f.Args(), in)
		if err != nil {
			return err
		}
	}
	key, err := minisign.PublicKeyFromFile(*keyFile)
	if err != nil {
		return errors.New("cannot load pinned minisign public key")
	}
	store := release.Store{Dir: dir, Key: key}
	src := release.Source{Location: source}
	switch f.Name() {
	case "check-publication":
		return publication.Check(ctx, key, src, history, clock())
	case "sync":
		if control == "" {
			control = source
		}
		full := &src
		if controlOnly {
			full = nil
		}
		return store.Sync(ctx, release.Source{Location: control}, full, clock())
	case "verify":
		db, err := src.Inspect(ctx, key, clock())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(db.Manifest)
	case "match":
		result, err := store.Match(img, clock)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	}
	db, err := store.Load(clock())
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	if err := json.NewEncoder(w).Encode(map[string]any{
		"format": pack.Magic, "fingerprint": fingerprint.Version, "count": len(db.Rows),
		"snapshot": db.Manifest.Snapshot, "revision": db.Revision, "valid_until": db.ValidUntil,
	}); err != nil {
		return err
	}
	if err := pack.WriteRows(w, db.Rows); err != nil {
		return err
	}
	return w.Flush()
}

func readCatalog(dir string) (registry.Catalog, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return registry.Catalog{}, err
	}
	defer root.Close()
	return registry.Read(root.FS())
}
