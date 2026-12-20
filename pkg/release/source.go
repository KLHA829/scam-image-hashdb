package release

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"aead.dev/minisign"
	"github.com/KLHA829/scam-image-hashdb/pkg/pack"
)

// Source fetches only named release assets. A source may be an offline
// directory or an explicit HTTPS prefix (e.g. a GitHub release download URL).
type Source struct {
	Location string
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("release asset exceeds size limit")
	}
	return data, nil
}

func readLocal(file string, limit int64) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected regular file")
	}
	return readBounded(f, limit)
}

func (s Source) get(ctx context.Context, name string, limit int64) ([]byte, error) {
	if s.Location == "" {
		return nil, errors.New("missing source")
	}
	if !strings.Contains(s.Location, "://") {
		return readLocal(filepath.Join(s.Location, name), limit)
	}
	base, err := url.Parse(s.Location)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("source must be a directory or HTTPS release prefix")
	}
	client := http.Client{Timeout: 60 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("invalid redirect")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.JoinPath(name).String(), nil)
	if err != nil {
		return nil, errors.New("invalid asset request")
	}
	req.Header.Set("Accept-Encoding", "identity")
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot fetch %s", name)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", name, res.StatusCode)
	}
	return readBounded(res.Body, limit)
}

func (s Source) document(ctx context.Context, name string) (Document, error) {
	var d Document
	var err error
	d.Body, err = s.get(ctx, name, MaxMetadata)
	if err != nil {
		return d, err
	}
	d.Signature, err = s.get(ctx, name+".minisig", MaxSignature)
	return d, err
}

func (s Source) metadata(ctx context.Context, key minisign.PublicKey, full bool) (verified, error) {
	control, err := s.document(ctx, "revocations.json")
	if err != nil {
		return verified{}, err
	}
	state := State{Control: control}
	if full {
		manifest, err := s.document(ctx, "manifest.json")
		if err != nil {
			return verified{}, err
		}
		state.Manifest = &manifest
	}
	return state.authenticate(key)
}

// Inspect verifies a detached release without installing it.
func (s Source) Inspect(ctx context.Context, key minisign.PublicKey, now time.Time) (Database, error) {
	v, err := s.metadata(ctx, key, true)
	if err != nil {
		return Database{}, err
	}
	return s.inspect(ctx, v, now)
}

func (s Source) inspect(ctx context.Context, v verified, now time.Time) (Database, error) {
	if err := v.usable(now); err != nil {
		return Database{}, err
	}
	data, err := s.get(ctx, v.manifest.File(), pack.MaxCompressed)
	if err != nil {
		return Database{}, err
	}
	return v.decode(data)
}
