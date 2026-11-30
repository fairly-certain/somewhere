package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// The suite times (development-loop-plan.md, phase 3, item 6): one line for each test suite
// over suiteFloor seconds, devloop.suite.<name>.seconds, from reports the make target leaves.
// A Rust suite is one nextest test binary, such as forge-kernel's kernel tests, timed as the
// sum of its tests' times in nextest's JUnit report: nextest runs the tests of every binary
// side by side, so a binary has no wall time of its own. A Go suite is one package, timed by
// the elapsed time go test -json gives its package result. With several reports of one kind
// each suite is judged on its best, the least time, so that a run slowed by another agent on
// the host does not set the line.

// suiteFloor is the least time, in seconds, a suite needs for a line of its own; a suite
// with a threshold always has one, so a suite that becomes fast is still checked.
const suiteFloor = 5.0

// suitePrefix starts every suite metric, and suiteSuffix ends it.
const (
	suitePrefix = "devloop.suite."
	suiteSuffix = ".seconds"
)

// goModules are the Go module paths cut from a package's name to name its suite.
var goModules = []string{
	"github.com/fairly-certain/somewhere/clients/cli/",
	"github.com/fairly-certain/somewhere/runtime/",
	"github.com/fairly-certain/somewhere/tools/",
}

// suiteReports are the reports the suite times read: nextest's JUnit reports and go test
// -json outputs, each a run of the whole suite.
type suiteReports struct {
	rust [][]byte
	goJS [][]byte
}

// files is a flag that may be given more than once, each a file's path.
type files []string

func (f *files) String() string { return strings.Join(*f, ",") }

func (f *files) Set(path string) error {
	*f = append(*f, path)
	return nil
}

// readSuites reads the reports the flags name, and the thresholds file for the suites that
// have a threshold. A report named that does not exist is an error: the make target names
// only the reports it has.
func readSuites(rust, goJSON files, thresholds string) (suiteReports, func(string) bool, error) {
	var r suiteReports
	for _, set := range []struct {
		paths files
		into  *[][]byte
	}{{rust, &r.rust}, {goJSON, &r.goJS}} {
		for _, path := range set.paths {
			data, err := os.ReadFile(path) // #nosec G304 -- a report the make target names.
			if err != nil {
				return r, nil, err
			}
			*set.into = append(*set.into, data)
		}
	}
	th, err := scorecard.LoadThresholds(thresholds)
	if err != nil {
		return r, nil, err
	}
	tracked := func(metric string) bool {
		_, ok := th[metric+"@"+scorecard.RunDevLoop]
		return ok
	}
	return r, tracked, nil
}

// junitReport is the part of nextest's JUnit report the suite times read.
type junitReport struct {
	Suites []struct {
		Name  string `xml:"name,attr"`
		Cases []struct {
			Time string `xml:"time,attr"`
		} `xml:"testcase"`
	} `xml:"testsuite"`
}

// rustSuites are the seconds of each test binary in one nextest JUnit report, by the binary's
// nextest name, such as forge-kernel::kernel.
func rustSuites(report []byte) (map[string]float64, error) {
	var r junitReport
	if err := xml.Unmarshal(report, &r); err != nil {
		return nil, fmt.Errorf("the nextest JUnit report: %w", err)
	}
	out := map[string]float64{}
	for _, s := range r.Suites {
		total := 0.0
		for _, c := range s.Cases {
			if c.Time == "" {
				continue
			}
			t, err := strconv.ParseFloat(c.Time, 64)
			if err != nil {
				return nil, fmt.Errorf("the nextest JUnit report: %s: the time %q: %w", s.Name, c.Time, err)
			}
			total += t
		}
		out[s.Name] += total
	}
	return out, nil
}

// goEvent is the part of a go test -json event the suite times read.
type goEvent struct {
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Elapsed float64 `json:"Elapsed"`
}

// goSuites are the seconds of each package in one go test -json output, from the package's
// own pass or fail event. A package with no test files reports no time and has no suite.
func goSuites(report []byte) (map[string]float64, error) {
	out := map[string]float64{}
	scanner := bufio.NewScanner(bytes.NewReader(report))
	scanner.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for n := 1; scanner.Scan(); n++ {
		text := bytes.TrimSpace(scanner.Bytes())
		if len(text) == 0 || text[0] != '{' {
			continue // go test's own lines, such as a build failure's
		}
		var e goEvent
		if err := json.Unmarshal(text, &e); err != nil {
			return nil, fmt.Errorf("the go test -json output, line %d: %w", n, err)
		}
		if e.Test == "" && e.Package != "" && (e.Action == "pass" || e.Action == "fail") {
			out[e.Package] = e.Elapsed
		}
	}
	return out, scanner.Err()
}

// suiteName is a suite's metric name: rust.<binary> or go.<package>, its separators dots.
func suiteName(lang, name string) string {
	for _, mod := range goModules {
		if trimmed, ok := strings.CutPrefix(name, mod); ok {
			name = trimmed
			break
		}
	}
	name = strings.NewReplacer("::", ".", "/", ".", " ", "_", "@", "_").Replace(name)
	return lang + "." + name
}

// suiteLines are the lines of the suite times: for each suite the least of its times over the
// reports of its kind, written when over suiteFloor or when tracked names its metric. Each
// line's n is the number of reports that timed the suite, and its time is rounded to a tenth
// of a second. Each written suite's every time goes to log, so that its threshold can be set
// from the slowest run on a shared host.
func suiteLines(r suiteReports, tracked func(metric string) bool, log io.Writer) ([]scorecard.Line, error) {
	best := map[string]float64{}
	runs := map[string]int{}
	times := map[string][]string{}
	add := func(lang string, reports [][]byte, parse func([]byte) (map[string]float64, error)) error {
		for _, report := range reports {
			suites, err := parse(report)
			if err != nil {
				return err
			}
			for name, secs := range suites {
				metric := suitePrefix + suiteName(lang, name) + suiteSuffix
				if old, ok := best[metric]; !ok || secs < old {
					best[metric] = secs
				}
				runs[metric]++
				times[metric] = append(times[metric], strconv.FormatFloat(math.Round(secs*10)/10, 'f', -1, 64))
			}
		}
		return nil
	}
	if err := add("rust", r.rust, rustSuites); err != nil {
		return nil, err
	}
	if err := add("go", r.goJS, goSuites); err != nil {
		return nil, err
	}
	var lines []scorecard.Line
	for _, metric := range slices.Sorted(maps.Keys(best)) {
		secs := best[metric]
		if secs <= suiteFloor && (tracked == nil || !tracked(metric)) {
			continue
		}
		if log != nil {
			fmt.Fprintf(log, "sw-dev-loop: %s: %s s\n", metric, strings.Join(times[metric], ", "))
		}
		lines = append(lines, scorecard.Line{Metric: metric, Value: math.Round(secs*10) / 10, Unit: "s", Stat: "best", N: runs[metric]})
	}
	return lines, nil
}
