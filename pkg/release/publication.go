package release

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"aead.dev/minisign"
)

// Publication binds a workflow's intended tag and operation to signed assets.
// Snapshot zero denotes a control-only publication.
type Publication struct {
	Snapshot uint64
	Revision uint64
	Disabled bool
}

// Check runs before either GitHub write. History contains the highest numbered
// db-vN and control-rN (if any) plus control-v1, each in its own tag directory.
func (p Publication) Check(ctx context.Context, key minisign.PublicKey, source Source, history string, now time.Time) error {
	old, err := published(ctx, key, history)
	if err != nil {
		return fmt.Errorf("cannot establish signed publication history: %w", err)
	}
	next, err := source.metadata(ctx, key, p.Snapshot != 0)
	if err != nil {
		return err
	}
	c, m := next.control, next.manifest
	if c.Revision != p.Revision || c.Disabled != p.Disabled || m.Snapshot != p.Snapshot {
		return errors.New("publication inputs do not match signed assets")
	}
	if !fresh(c.Issued, now) {
		return ErrStale
	}
	if c.Revision <= old.control.Revision {
		return ErrRollback
	}
	if err := checkControl(old.control, c); err != nil {
		return err
	}
	if old.control.Disabled && !c.Disabled && c.Floor != m.Snapshot {
		return ErrRecovery
	}
	if p.Snapshot == 0 {
		if old.manifest.Snapshot == 0 {
			return errors.New("first publication must be a full snapshot")
		}
		return nil
	}
	if m.Snapshot <= old.manifest.Snapshot || m.Created < old.manifest.Created || m.Created != c.Issued {
		return ErrRollback
	}
	db, err := source.inspect(ctx, next, now)
	if err != nil {
		return err
	}
	if len(db.Rows) != m.Count {
		return errors.New("new snapshot includes withdrawn records")
	}
	return nil
}

func published(ctx context.Context, key minisign.PublicKey, history string) (verified, error) {
	var full verified
	var control, alias Control
	tags, err := os.ReadDir(history)
	if err != nil || len(tags) == 0 {
		return full, err
	}
	for _, tag := range tags {
		name := tag.Name()
		src := Source{Location: filepath.Join(history, name)}
		// Old metadata is a high-water mark even after its matching lifetime.
		v, err := src.metadata(ctx, key, strings.HasPrefix(name, "db-v"))
		if err != nil {
			return verified{}, err
		}
		switch {
		case name == "control-v1":
			alias = v.control
		case name == fmt.Sprintf("db-v%d", v.manifest.Snapshot) && full.manifest.Snapshot == 0:
			if v.manifest.Created != v.control.Issued || v.control.Disabled || v.control.Floor > v.manifest.Snapshot {
				return verified{}, ErrRollback
			}
			full = v
		case name == fmt.Sprintf("control-r%d", v.control.Revision) && control.Revision == 0:
			control = v.control
		default:
			return verified{}, errors.New("unexpected or mismatched release tag")
		}
	}
	if full.manifest.Snapshot == 0 || control.Revision == full.control.Revision {
		return verified{}, ErrRollback
	}
	if control.Revision > full.control.Revision {
		control, full.control = full.control, control
	}
	if err := checkControl(control, full.control); err != nil {
		return verified{}, err
	}
	if alias.Revision != full.control.Revision || checkControl(full.control, alias) != nil {
		return verified{}, errors.New("repair control-v1 from the latest signed release before publishing")
	}
	return full, nil
}
