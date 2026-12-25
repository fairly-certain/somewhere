package fanout

import (
	"slices"
	"testing"
)

func TestParseJobs(t *testing.T) {
	for spec, want := range map[string][]string{
		"0-3":         {"0", "1", "2", "3"},
		"008-011":     {"008", "009", "010", "011"},
		"1, 4,intro":  {"1", "4", "intro"},
		"2-2":         {"2"},
		"0-1,7,a-b.c": {"0", "1", "7", "a-b.c"},
	} {
		got, err := ParseJobs(spec)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %v (%v), want %v", spec, got, err, want)
		}
	}
	// A name goes into a shell pattern and a file name on the machine, so nothing else is taken.
	for _, spec := range []string{"", "3-1", "1,1", "0-3,2", "../x", "a b", "$(x)", "-1", "1,,2", "0-999999999", "9-99999999999999999999999"} {
		if got, err := ParseJobs(spec); err == nil {
			t.Errorf("%q was taken as %d jobs", spec, len(got))
		}
	}
}
