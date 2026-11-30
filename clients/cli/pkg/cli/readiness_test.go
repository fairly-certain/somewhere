package cli

import (
	"bytes"
	"encoding/json"
	"testing"
)

// A checklist in a terminal: a mark, the detail and the fix for each step, and each step
// not checked yet.
func TestTheChecklistRendersEachStepItsFixAndWhatIsUnchecked(t *testing.T) {
	var view readinessView
	data := `{"rows":[{"step":"profile","holds":true,"detail":"in place","fix":null,"freshness":"current"},
		{"step":"root helper","holds":false,"detail":"not running","fix":{"kind":"interaction","title":"Answer","operation":"op_01M6GZ0NM81S1D9JQ8GS4GHR61","arguments":{"attempt":"attempt-2"}},"freshness":"stale"}],
		"coverage":[{"source":"vpn/profile","status":"checked","freshness":"current","complete":true},{"source":"vpn/split-dns","status":"unchecked","freshness":"unknown","complete":false,"detail":"Not checked yet."}]}`
	if err := json.Unmarshal([]byte(data), &view); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := renderReadiness(&out, view); err != nil {
		t.Fatal(err)
	}
	want := "✓ profile: in place\n✗ root helper: not running (stale)\n  fix: Answer (op_01M6GZ0NM81S1D9JQ8GS4GHR61 attempt-2)\n? split-dns unchecked: Not checked yet.\n"
	if out.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", out.String(), want)
	}
}
