// Package lint proves that the phase 2 Go lints in cli/.golangci.yml fire. The planted
// examples are kept in testdata/plant as .go.txt files, so neither ./... nor the pre-commit
// hook lints them; the test copies them into a module of their own outside the tree.
package lint

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	versionLine = regexp.MustCompile(`(?m)^GOLANGCI_LINT_VERSION \?= (\S+)$`)
	wantComment = regexp.MustCompile(`// want( next)?: (\w+)$`)
	dslModule   = "github.com/quasilyte/go-ruleguard/dsl"
	classText   = regexp.MustCompile(`^(?:use of .* forbidden because "|ruleguard: )(\w+): `)
)

// TestPlantedLints runs the pinned golangci-lint with the repository's configuration over a
// copy of testdata/plant. Each line marked `// want: <class>` (or the line after `// want next:
// <class>`) must have exactly that finding, and no other line may have one.
func TestPlantedLints(t *testing.T) {
	if testing.Short() {
		t.Skip("runs golangci-lint")
	}
	config, err := filepath.Abs("../../.golangci.yml")
	if err != nil {
		t.Fatal(err)
	}
	// A module of its own in a temporary directory, which the test removes even when it fails.
	// It requires the ruleguard DSL at cli's version, since ruleguard resolves the rules'
	// import through the module it lints.
	planted := t.TempDir()
	sums, err := os.ReadFile("../go.sum")
	if err != nil {
		t.Fatal(err)
	}
	var dslSums []string
	for _, line := range strings.Split(string(sums), "\n") {
		if strings.HasPrefix(line, dslModule+" ") {
			dslSums = append(dslSums, line)
		}
	}
	if len(dslSums) == 0 {
		t.Fatalf("cli/go.sum has no %s", dslModule)
	}
	version := strings.Fields(dslSums[0])[1]
	version = strings.TrimSuffix(version, "/go.mod")
	module := fmt.Sprintf("module plant\n\ngo 1.26\n\nrequire %s %s\n", dslModule, version)
	if err := os.WriteFile(filepath.Join(planted, "go.mod"), []byte(module), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(planted, "go.sum"), []byte(strings.Join(dslSums, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := plantedWants(t, planted)
	got, output := findings(t, planted, "--config", config, "./...")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("findings differ\n got: %q\nwant: %q\n%s", got, want, output)
	}
	for _, class := range []string{"time", "files", "process", "cause", "musttag", "nolintlint"} {
		if !slices.ContainsFunc(want, func(line string) bool { return strings.HasSuffix(line, " "+class) }) {
			t.Errorf("no planted example of %s", class)
		}
	}
}

// TestTheHomesStayExempt lints the two homes, which make the calls their classes ban, and
// expects no finding: a removed path exclusion would report them.
func TestTheHomesStayExempt(t *testing.T) {
	if testing.Short() {
		t.Skip("runs golangci-lint")
	}
	config, err := filepath.Abs("../../.golangci.yml")
	if err != nil {
		t.Fatal(err)
	}
	for file, call := range map[string]string{
		"../../runtime/internal/atomicfile/atomicfile.go": "os.Rename(",
		"../../runtime/internal/runner/runner.go":         "exec.CommandContext(",
	} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(source, []byte(call)) {
			t.Fatalf("%s no longer calls %s, so this test proves nothing; plant another call", file, call)
		}
	}
	if got, output := findings(t, "../../runtime", "--config", config, "./internal/atomicfile", "./internal/runner"); len(got) != 0 {
		t.Fatalf("the homes have findings %q\n%s", got, output)
	}
}

// findings runs the pinned golangci-lint in dir with args and answers file:line class for each
// finding, and the linter's output.
func findings(t *testing.T, dir string, args ...string) ([]string, []byte) {
	t.Helper()
	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	version := versionLine.FindSubmatch(makefile)
	if version == nil {
		t.Fatal("GOLANGCI_LINT_VERSION not found in cli/Makefile")
	}
	report := filepath.Join(t.TempDir(), "report.json")
	command := exec.Command("go", append([]string{"run",
		"github.com/golangci/golangci-lint/v2/cmd/golangci-lint@" + string(version[1]),
		"run", "--output.json.path", report, "--output.text.path", "stderr"}, args...)...)
	command.Dir = dir
	output, runErr := command.CombinedOutput()
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("golangci-lint wrote no report (%v): %s", runErr, output)
	}
	var parsed struct {
		Issues []struct {
			FromLinter string `json:"FromLinter"`
			Text       string `json:"Text"`
			Pos        struct {
				Filename string `json:"Filename"`
				Line     int    `json:"Line"`
			} `json:"Pos"`
		} `json:"Issues"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, issue := range parsed.Issues {
		class := issue.FromLinter
		if match := classText.FindStringSubmatch(issue.Text); match != nil {
			class = match[1]
		}
		got = append(got, fmt.Sprintf("%s:%d %s", filepath.Base(issue.Pos.Filename), issue.Pos.Line, class))
	}
	return got, output
}

// plantedWants copies each testdata/plant/*.go.txt into dir as a .go file and answers the
// findings its want comments name.
func plantedWants(t *testing.T, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob("testdata/plant/*.go.txt")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSuffix(filepath.Base(path), ".txt")
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for line := 1; scanner.Scan(); line++ {
			match := wantComment.FindStringSubmatch(scanner.Text())
			if match == nil {
				continue
			}
			target := line
			if match[1] != "" {
				target++
			}
			want = append(want, fmt.Sprintf("%s:%d %s", name, target, match[2]))
		}
	}
	return want
}
