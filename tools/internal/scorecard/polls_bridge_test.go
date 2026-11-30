package scorecard

import "testing"

func TestPollTestCodeAndWaitImportAcrossSplitGoRoots(t *testing.T) {
	t.Parallel()
	for _, wantTrue := range []string{
		"cli/pkg/a_test.go",
		"cli/internal/gates/g.go",
		"clients/cli/pkg/a_test.go",
		"runtime/pkg/a_test.go",
		"tools/pkg/a_test.go",
		"tools/internal/gates/g.go",
	} {
		if !PollTestCode(wantTrue) {
			t.Errorf("PollTestCode(%q) = false, want true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"clients/cli/pkg/a.go",
		"runtime/pkg/a.go",
		"tools/testdata/a_test.go",
		"daemon/foo/a_test.go",
	} {
		if PollTestCode(wantFalse) {
			t.Errorf("PollTestCode(%q) = true, want false", wantFalse)
		}
	}

	for _, imp := range []string{
		"github.com/fairly-certain/somewhere/cli/internal/testutil/wait",
		"github.com/fairly-certain/somewhere/clients/cli/internal/testutil/wait",
		"github.com/fairly-certain/somewhere/runtime/internal/testutil/wait",
		"github.com/fairly-certain/somewhere/tools/internal/testutil/wait",
	} {
		src := []byte("package p\n\nimport w \"" + imp + "\"\n\nfunc f() { w.Until(nil) }\n")
		lines, err := GoPolls("tools/pkg/a_test.go", src)
		if err != nil {
			t.Fatalf("GoPolls(%s): %v", imp, err)
		}
		if len(lines) != 1 || lines[0] != 5 {
			t.Fatalf("GoPolls(%s) = %v, want [5]", imp, lines)
		}
	}
}
