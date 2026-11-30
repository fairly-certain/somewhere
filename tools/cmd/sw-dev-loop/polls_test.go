package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// pollFixtures reads a file of testdata/polls by the name it stands for: poll_test.go is
// poll_test.go.fixture, so the repository's own counts never read the fixtures.
func pollFixtures(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join("testdata", "polls", filepath.Base(name)+".fixture"))
}

// marked gives the lines of text that end in "// poll".
func marked(text []byte) []int {
	var out []int
	for i, line := range bytes.Split(text, []byte("\n")) {
		if bytes.HasSuffix(bytes.TrimSpace(line), []byte("// poll")) {
			out = append(out, i+1)
		}
	}
	return out
}

// Each fixture's polls are exactly its lines that end "// poll": the wait helpers and the
// tickers under the names the file imports them by, a sleep only outside a _test.go file,
// and nothing in a synctest bubble, a string, a comment or a value that only shares a name.
func TestGoPollsFindEachPollAndNothingElse(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"cli/x/poll_test.go", "cli/internal/gates/harness.go", "cli/x/local_test.go"} {
		text, err := pollFixtures(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := goPolls(name, text)
		if err != nil {
			t.Fatal(err)
		}
		if want := marked(text); !slices.Equal(got, want) {
			t.Errorf("%s: polls on lines %v, want %v", name, got, want)
		}
	}
}

// The same sleep is a poll in the gates' apparatus and the time lint's in a test file.
func TestASleepIsAPollOnlyOutsideATestFile(t *testing.T) {
	t.Parallel()
	text, err := pollFixtures("harness.go")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := goPolls("cli/internal/gates/harness_test.go", text); err != nil || len(got) != 0 {
		t.Errorf("a test file's sleep counted as a poll: %v %v", got, err)
	}
}

// Test code is a _test.go file under cli/ or any Go file of the gates, outside testdata.
func TestPollTestCodeIsTheGoTestFilesAndTheGates(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"cli/internal/x/a_test.go":             true,
		"cli/internal/gates/harness.go":        true,
		"cli/internal/gates/fleet_test.go":     true,
		"cli/internal/x/a.go":                  false,
		"cli/internal/gates/testdata/a.go":     false,
		"cli/internal/x/testdata/a_test.go":    false,
		"guest/sw-guestd/a_test.go":            false,
		"cli/internal/testutil/wait/wait.go":   false,
		"cli/internal/gates/harness.go.orig":   false,
		"cli/internal/testutil/wait/x_test.rs": false,
	} {
		if got := pollTestCode(name); got != want {
			t.Errorf("pollTestCode(%q) = %v, want %v", name, got, want)
		}
	}
}

// The line counts every poll of the tracked test code, with n its files, skips a file the
// working tree has deleted and any file that is not test code, and logs the packages with the
// most.
func TestPollLinesCountTheTrackedTestCode(t *testing.T) {
	t.Parallel()
	files := "cli/x/poll_test.go\x00cli/internal/gates/harness.go\x00cli/x/local_test.go\x00cli/x/gone_test.go\x00cli/x/poll.go\x00"
	var log strings.Builder
	read := func(name string) ([]byte, error) {
		if name == "cli/x/poll.go" {
			t.Errorf("read %s, which is not test code", name)
		}
		return pollFixtures(name)
	}
	lines, err := pollLines(deps{git: repo{files: files}.git, read: read, log: &log})
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0].Metric != metricPollsGo || lines[0].Value != 6 || lines[0].N != 3 || lines[0].Unit != "count" {
		t.Fatalf("lines %+v, want one %s of 6 in 3 files", lines, metricPollsGo)
	}
	if want := "6 polls on the wall clock in 3 Go test files; the most: cli/x 5, cli/internal/gates 1"; !strings.Contains(log.String(), want) {
		t.Errorf("log %q, want %q", log.String(), want)
	}
}

// A file that does not parse fails the count, naming it.
func TestPollLinesRefuseAFileThatDoesNotParse(t *testing.T) {
	t.Parallel()
	read := func(string) ([]byte, error) { return []byte("package p\nfunc {"), nil }
	_, err := pollLines(deps{git: repo{files: "cli/x/bad_test.go\x00"}.git, read: read, log: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "cli/x/bad_test.go:2") {
		t.Fatalf("a file that does not parse: %v", err)
	}
}
