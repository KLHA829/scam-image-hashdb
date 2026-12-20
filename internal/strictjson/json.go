// Package strictjson defines the repository's single canonical JSON encoding.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Decode accepts only the compact encoding produced by json.Marshal on the
// target type. The round trip also rejects duplicate keys, field aliases,
// unknown fields and null in place of a non-nullable value.
func Decode(data []byte, dst any) error {
	if err := json.Unmarshal(data, dst); err != nil {
		return err
	}
	canonical, err := json.Marshal(dst)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, canonical) {
		return errors.New("noncanonical JSON: check field names, order, whitespace and duplicates")
	}
	return nil
}
