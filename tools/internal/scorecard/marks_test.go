package scorecard

import (
	"os"
	"testing"
)

// The counter's own files in package scorecard hold no mark: their comments show the forms
// without being counted.
func TestScorecardCounterFilesCountNoMark(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"marks.go", "rustlex.go", "swiftlex.go", "polls.go", "marks_test.go"} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		if err := MarkCounts(name, text, counts); err != nil || len(counts) != 0 {
			t.Errorf("%s: counted %v, %v", name, counts, err)
		}
	}
}
