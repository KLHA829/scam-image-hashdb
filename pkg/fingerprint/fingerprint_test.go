package fingerprint

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/KLHA829/scam-image-hashdb/pkg/canonical"
)

func TestTextDigest(t *testing.T) {
	var d Digest
	for _, bad := range []string{"", strings.Repeat("f", 63), strings.Repeat("AF", 32), strings.Repeat("gh", 32)} {
		if d.UnmarshalText([]byte(bad)) == nil {
			t.Fatal(bad)
		}
	}
	s := strings.Repeat("ff", 32)
	if d.UnmarshalText([]byte(s)) != nil || d.String() != s || Distance(d, Digest{}) != 256 {
		t.Fatal(d)
	}
}

func TestInputBudget(t *testing.T) {
	r := bytes.NewReader(make([]byte, canonical.MaxBytes+100))
	if _, err := Hash(r); !errors.Is(err, canonical.ErrOverBudget) || r.Len() != 99 {
		t.Fatal(err, r.Len())
	}
}
