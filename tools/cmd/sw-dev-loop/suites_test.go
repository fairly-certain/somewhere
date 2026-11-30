package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// junit is a nextest JUnit report in nextest's own shape: two binaries, a retried test with
// its flaky run, and a test with no time.
func junit(kernel, store string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="4" failures="0" errors="0" uuid="u" timestamp="2026-11-17T05:00:00Z" time="9.000">
    <testsuite name="forge-kernel::kernel" tests="2" disabled="0" errors="0" failures="0">
        <testcase name="schedule::a" classname="forge-kernel::kernel" timestamp="2026-11-17T05:00:00Z" time="` + kernel + `">
            <flakyFailure message="code 101" type="test failure">once</flakyFailure>
        </testcase>
        <testcase name="schedule::b" classname="forge-kernel::kernel" timestamp="2026-11-17T05:00:00Z" time="2.000"/>
    </testsuite>
    <testsuite name="forge-store" tests="2" disabled="0" errors="0" failures="0">
        <testcase name="tests::fast" classname="forge-store" timestamp="2026-11-17T05:00:00Z" time="` + store + `"/>
        <testcase name="tests::skipped" classname="forge-store"/>
    </testsuite>
</testsuites>
`)
}

// goJSONOutput is a go test -json output: a package with tests, one with none, and go's own
// line about a build.
func goJSONOutput(machined string) []byte {
	return []byte(`{"Action":"start","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined"}
{"Action":"run","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined","Test":"TestX"}
{"Action":"pass","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined","Test":"TestX","Elapsed":3}
{"Action":"pass","Package":"github.com/fairly-certain/somewhere/runtime/internal/machined","Elapsed":` + machined + `}
{"Action":"skip","Package":"github.com/fairly-certain/somewhere/clients/cli/cmd/forge","Elapsed":0}
# a line of go's own
{"Action":"fail","Package":"github.com/fairly-certain/somewhere/tools/internal/gates","Elapsed":4.2}
`)
}

func values(lines []scorecard.Line) map[string]float64 {
	out := map[string]float64{}
	for _, l := range lines {
		out[l.Metric] = l.Value
	}
	return out
}

// Each Rust binary's time is the sum of its tests' times, each Go package's its own elapsed
// time; a suite over 5 s, or with a threshold, has a line, judged on its best report, named
// for its binary or package.
func TestSuiteLinesTakeEachSuitesBestOverTheFloor(t *testing.T) {
	t.Parallel()
	r := suiteReports{
		rust: [][]byte{junit("9.000", "1.000"), junit("4.500", "1.200")},
		goJS: [][]byte{goJSONOutput("12.5"), goJSONOutput("30")},
	}
	tracked := func(metric string) bool { return metric == "devloop.suite.go.internal.gates.seconds" }
	lines, err := suiteLines(r, tracked, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := values(lines)
	want := map[string]float64{
		"devloop.suite.rust.forge-kernel.kernel.seconds": 6.5,
		"devloop.suite.go.internal.machined.seconds":     12.5,
		"devloop.suite.go.internal.gates.seconds":        4.2,
	}
	if len(got) != len(want) {
		t.Fatalf("lines %v, want %v", got, want)
	}
	for metric, v := range want {
		if got[metric] != v {
			t.Errorf("%s = %g, want %g (all: %v)", metric, got[metric], v, got)
		}
	}
	for _, l := range lines {
		if l.Unit != "s" || l.N != 2 {
			t.Errorf("%s: unit %q, n=%d; want s and n=2", l.Metric, l.Unit, l.N)
		}
	}
}

// With no report there are no suite lines, and a report that cannot be read fails the count.
func TestSuiteLinesNeedReadableReports(t *testing.T) {
	t.Parallel()
	if lines, err := suiteLines(suiteReports{}, nil, nil); err != nil || len(lines) != 0 {
		t.Errorf("no reports: %v, %v", lines, err)
	}
	if _, err := suiteLines(suiteReports{rust: [][]byte{[]byte("<testsuites><testsuite name=\"x\"><testcase time=\"soon\"/></testsuite></testsuites>")}}, nil, nil); err == nil || !strings.Contains(err.Error(), `"soon"`) {
		t.Errorf("a bad time: %v", err)
	}
	if _, err := suiteLines(suiteReports{goJS: [][]byte{[]byte("{not json\n")}}, nil, nil); err == nil {
		t.Error("a bad go test -json line passed")
	}
}

// readSuites reads the named reports and knows which suites the thresholds track; a report
// named that is missing is an error.
func TestReadSuitesReadsTheReportsAndTheTrackedSuites(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	report := filepath.Join(dir, "junit.xml")
	thresholds := filepath.Join(dir, "thresholds.json")
	if err := os.WriteFile(report, junit("1", "1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(thresholds, []byte(`{"devloop.suite.rust.forge-store.seconds@dev-loop": {"limit":2,"unit":"s","better":"lower","noise":0.5,"reason":"r"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, tracked, err := readSuites(files{report}, nil, thresholds)
	if err != nil || len(r.rust) != 1 || len(r.goJS) != 0 {
		t.Fatalf("%d %d %v", len(r.rust), len(r.goJS), err)
	}
	if !tracked("devloop.suite.rust.forge-store.seconds") || tracked("devloop.suite.rust.forge-kernel.kernel.seconds") {
		t.Error("tracked does not follow the thresholds")
	}
	lines, err := suiteLines(r, tracked, nil)
	if err != nil || values(lines)["devloop.suite.rust.forge-store.seconds"] != 1 {
		t.Errorf("a tracked suite under the floor has no line: %v %v", lines, err)
	}
	if _, _, err := readSuites(files{filepath.Join(dir, "none.xml")}, nil, thresholds); err == nil {
		t.Error("a missing report passed")
	}
}

// Every run's time of each written suite is logged, so a threshold can be set from the slowest.
func TestSuiteLinesLogEveryRunsTime(t *testing.T) {
	t.Parallel()
	var log strings.Builder
	r := suiteReports{rust: [][]byte{junit("9.000", "1.000"), junit("4.500", "1.200")}}
	if _, err := suiteLines(r, nil, &log); err != nil {
		t.Fatal(err)
	}
	if want := "sw-dev-loop: devloop.suite.rust.forge-kernel.kernel.seconds: 11, 6.5 s\n"; log.String() != want {
		t.Errorf("the log %q, want %q", log.String(), want)
	}
}

// dev-loop-measures removes the report before each Rust run, so a failed build cannot leave an
// old one to be measured, and a failed Rust or Go run fails the command.
func TestTheSuiteRunsRemoveTheOldReportAndFailOnAFailedSuite(t *testing.T) {
	t.Parallel()
	text, err := os.ReadFile(filepath.Join("..", "..", "mk", "scorecard.mk"))
	if err != nil {
		t.Fatal(err)
	}
	recipe := string(text)
	remove := strings.Index(recipe, `rm -f "$$junit"`)
	run := strings.Index(recipe, "cargo nextest run --locked --workspace")
	if remove < 0 || run < 0 || remove > run {
		t.Errorf("the old report is not removed before the Rust run: rm at %d, run at %d", remove, run)
	}
	for _, failed := range []string{"the Rust suites failed in run $$run:", "the Go suites failed in run $$run:"} {
		i := strings.Index(recipe, failed)
		if i < 0 {
			t.Errorf("no failure branch %q", failed)
			continue
		}
		branch, _, _ := strings.Cut(recipe[i:], "}")
		if !strings.Contains(branch, "exit 1") {
			t.Errorf("the branch %q does not fail the command: %s", failed, branch)
		}
	}
}
