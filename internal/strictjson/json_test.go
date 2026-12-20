package strictjson

import "testing"

func TestCanonical(t *testing.T) {
	var r struct {
		Name string `json:"name"`
	}
	if err := Decode([]byte(`{"name":"example"}`), &r); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"name":"a","name":"b"}`, `{"NAME":"abc"}`, `{"name":null}`, `{"name":"a","other":1}`, `{} {}`, `{`} {
		if err := Decode([]byte(bad), &r); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
