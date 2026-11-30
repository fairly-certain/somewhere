package machined

import "testing"

func TestBuilderStorageRefusalLine(t *testing.T) {
	for in, want := range map[string]string{
		"builder storage refused at line 123\n":  " at builder_storage.py line 123",
		"builder storage refused at line 0":      " at builder_storage.py line 0",
		"builder storage refused\n":              "",
		"builder storage refused at line 12a\n":  "",
		"builder storage refused at line 123456": "",
		"/etc/passwd leaked\n":                   "",
	} {
		if got := builderStorageRefusalLine([]byte(in)); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
