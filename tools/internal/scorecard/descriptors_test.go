package scorecard_test

import (
	"os"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills/generate"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// TestQualityDescriptorCoverage counts the capabilities the generated skills describe for
// an agent to call that lack an example or prerequisites (quality-loop.md, Q1), from the
// Rust registry forged --print-registry printed into SOMEWHERE_SKILLS_REGISTRY, which make p7-run
// prints. They are recorded to the scorecard under the quick run kind, where a ratchet only
// lets each count fall. A summary and selection guidance are required.
func TestQualityDescriptorCoverage(t *testing.T) {
	path := os.Getenv("SOMEWHERE_SKILLS_REGISTRY")
	if path == "" {
		t.Skip("SOMEWHERE_SKILLS_REGISTRY names no registry: make p7-quick prints forged's")
	}
	file, err := os.Open(path) // #nosec G304 -- the registry the p7 target printed.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	reg, err := generate.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	rows := reg.Callable()
	var noExample, noPrerequisites int
	for _, r := range rows {
		if strings.TrimSpace(r.Summary) == "" || r.Selection.UseWhen == "" {
			t.Errorf("%s has no summary or selection guidance", r.Capability)
		}
		if len(r.Example) == 0 || string(r.Example) == "null" {
			noExample++
		}
		if len(r.Prerequisites) == 0 {
			noPrerequisites++
		}
	}
	t.Logf("quality | descriptors | %d capabilities, %d without an example, %d without prerequisites", len(rows), noExample, noPrerequisites)
	count := func(metric string, n int) scorecard.Line {
		return scorecard.Stamp(scorecard.Line{Metric: metric, Run: scorecard.RunQuick, Value: float64(n), Unit: "count", Stat: "value", N: len(rows)})
	}
	if err := scorecard.Record(count("quality.descriptors.without_example", noExample), count("quality.descriptors.without_prerequisites", noPrerequisites)); err != nil {
		t.Errorf("scorecard: %v", err)
	}
}
