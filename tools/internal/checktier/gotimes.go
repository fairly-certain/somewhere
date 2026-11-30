package checktier

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
)

// ImporterBudgetSeconds is the most a direct importer's tests may take, by the table in
// gotimes.json, for smoke to run them. A slower importer is left to targeted, which runs every
// package. A changed package is always tested, and a package the table does not name counts as
// within the budget. FullImportersEnv switches the budget off.
const ImporterBudgetSeconds = 30

// FullImportersEnv, set to 1, makes smoke run every direct importer's tests, the budget off:
// for the last guards before code leaves the machine, the pre-push hook and a land.
const FullImportersEnv = "SOMEWHERE_SMOKE_FULL_IMPORTERS"

// RemeasureSeconds is the time over which make go-test-times runs a package's tests a
// second time and keeps the faster, since a single run on a loaded host can be far slower.
const RemeasureSeconds = 5

// GoTime is one package's test time without the race detector, and the commit it was
// measured at.
type GoTime struct {
	Seconds float64 `json:"seconds"`
	Commit  string  `json:"commit"`
}

// GoTimesTable is gotimes.json: the commit, the host's load average when the measurement
// started and ended, and each package's time.
type GoTimesTable struct {
	Commit   string            `json:"commit"`
	Load     string            `json:"load"`
	Packages map[string]GoTime `json:"packages"`
}

// goTimesTable is the committed table, written by make go-test-times.
//
//go:embed gotimes.json
var goTimesTable []byte

// GoTimes are the committed table's times by package, relative to the cli module, such as
// internal/baseinputs.
func GoTimes() (map[string]GoTime, error) {
	var table GoTimesTable
	if err := json.Unmarshal(goTimesTable, &table); err != nil {
		return nil, fmt.Errorf("checktier/gotimes.json: %w", err)
	}
	return table.Packages, nil
}

// MeasureGoTimes reads runs of go test -json and answers each package's best time over the
// runs, from its pass or fail events, recorded at commit. A package with no test files has
// none.
func MeasureGoTimes(commit string, runs ...io.Reader) (map[string]GoTime, error) {
	out := map[string]GoTime{}
	for _, r := range runs {
		times, err := packageTimes(r)
		if err != nil {
			return nil, err
		}
		for pkg, seconds := range times {
			if best, ok := out[pkg]; !ok || seconds < best.Seconds {
				out[pkg] = GoTime{Seconds: seconds, Commit: commit}
			}
		}
	}
	return out, nil
}

// SlowPackages are the packages of a go test -json run whose tests took over seconds, as
// repository-relative package paths (e.g. runtime/internal/machined), sorted.
func SlowPackages(r io.Reader, seconds float64) ([]string, error) {
	times, err := packageTimes(r)
	if err != nil {
		return nil, err
	}
	var out []string
	for pkg, t := range times {
		if t > seconds {
			out = append(out, pkg)
		}
	}
	sort.Strings(out)
	return out, nil
}

// packageTimes reads one go test -json run: each package's time, to a tenth of a second.
func packageTimes(r io.Reader) (map[string]float64, error) {
	out := map[string]float64{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1<<20), 1<<26)
	for scanner.Scan() {
		var event struct {
			Action  string  `json:"Action"`
			Package string  `json:"Package"`
			Test    string  `json:"Test"`
			Elapsed float64 `json:"Elapsed"`
		}
		line := scanner.Bytes()
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		if err := json.Unmarshal(line, &event); err != nil {
			return nil, fmt.Errorf("go test -json: %w", err)
		}
		if event.Test != "" || (event.Action != "pass" && event.Action != "fail") || event.Package == "" {
			continue
		}
		out[shortPath(event.Package)] = math.Round(event.Elapsed*10) / 10
	}
	return out, scanner.Err()
}

func shortPath(p string) string {
	for _, mod := range GoModules {
		if p == mod.Path {
			return mod.Dir
		}
		if rel, ok := strings.CutPrefix(p, mod.Path+"/"); ok {
			return mod.Dir + "/" + rel
		}
	}
	return p
}
