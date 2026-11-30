package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// The weekly mutants report (development-loop-plan.md, phase 6 item 8): forge-dev-loop mutants
// reads the outcomes.json that cargo-mutants writes into mutants.out for a run over
// forge-kernel, appends a line for each count and the missed share to SCORECARD, and writes the
// missed mutants, one name a line, to the file --missed names: the checks no test can fail,
// which phase 7 reads.
//
//	forge-dev-loop mutants --commit COMMIT [--trial] [--missed FILE] OUTCOMES SCORECARD
//
// A run over a subset of the mutants, a shard or some files, is a trial: its lines go under the
// run kind mutants-trial, which no threshold holds, so a trial's small counts never pass as the
// whole crate's. A run that did not finish, whose baseline failed, or whose counts disagree with
// its outcomes is refused, with no line written.

// mutantsPackage is the one crate the report covers.
const mutantsPackage = "sw-kernel"

// mutantsPrefix starts every metric of the report.
const mutantsPrefix = "quality.mutants.kernel."

// The summaries cargo-mutants 27.1.0 gives each scenario in outcomes.json (src/outcome.rs,
// SummaryOutcome).
const (
	summarySuccess  = "Success"
	summaryCaught   = "CaughtMutant"
	summaryMissed   = "MissedMutant"
	summaryUnviable = "Unviable"
	summaryFailure  = "Failure"
	summaryTimeout  = "Timeout"
)

// outcomes is cargo-mutants' outcomes.json (src/outcome.rs, LabOutcome): every scenario run,
// the baseline included, and the counts of the mutants by summary.
type outcomes struct {
	Outcomes     []scenarioOutcome `json:"outcomes"`
	TotalMutants int               `json:"total_mutants"`
	Missed       int               `json:"missed"`
	Caught       int               `json:"caught"`
	Timeout      int               `json:"timeout"`
	Unviable     int               `json:"unviable"`
	Success      int               `json:"success"`
	StartTime    time.Time         `json:"start_time"`
	EndTime      *time.Time        `json:"end_time"`
	Version      string            `json:"cargo_mutants_version"`
}

// scenarioOutcome is one scenario's outcome. Its scenario is the string "Baseline" or an
// object holding the mutant.
type scenarioOutcome struct {
	Scenario json.RawMessage `json:"scenario"`
	Summary  string          `json:"summary"`
}

// mutant is the part of a mutant scenario the report reads.
type mutant struct {
	Name    string `json:"name"`
	Package string `json:"package"`
	File    string `json:"file"`
	Span    struct {
		Start struct {
			Line   int `json:"line"`
			Column int `json:"column"`
		} `json:"start"`
	} `json:"span"`
}

// mutantReport is what one outcomes file gives: the lines, not yet stamped, and the names of
// the missed mutants in file and line order.
type mutantReport struct {
	lines  []scorecard.Line
	missed []string
}

func runMutants(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("forge-dev-loop mutants", flag.ContinueOnError)
	flags.SetOutput(stderr)
	commit := flags.String("commit", "", "The commit the run mutated, as the scorecard's other lines name it")
	trial := flags.Bool("trial", false, "The run covered a subset of the mutants: record under mutants-trial, held to no threshold")
	missedPath := flags.String("missed", "", "Where to write the missed mutants, one a line")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 2 || *commit == "" {
		fmt.Fprintln(stderr, "forge-dev-loop mutants: give --commit and name the outcomes.json and the scorecard file")
		return 2
	}
	data, err := os.ReadFile(flags.Arg(0)) // #nosec G304 -- the outcomes file the make target names.
	if err != nil {
		fmt.Fprintln(stderr, "forge-dev-loop mutants:", err)
		return 2
	}
	run := scorecard.RunMutants
	if *trial {
		run = scorecard.RunMutantsTrial
	}
	report, err := readMutants(data, run, *commit)
	if err != nil {
		fmt.Fprintf(stderr, "forge-dev-loop mutants: %s: %v\n", flags.Arg(0), err)
		return 1
	}
	if *missedPath != "" {
		var list bytes.Buffer
		for _, name := range report.missed {
			list.WriteString(name + "\n")
		}
		if err := atomicfile.Write(*missedPath, list.Bytes(), 0o644, 0o755); err != nil {
			fmt.Fprintln(stderr, "forge-dev-loop mutants:", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s  %d missed mutant(s) listed in %s\n", run, len(report.missed), *missedPath)
	}
	for i := range report.lines {
		report.lines[i] = scorecard.Stamp(report.lines[i])
		l := report.lines[i]
		fmt.Fprintf(stdout, "%s  %s = %g %s (%s, n=%d)\n", run, l.Key(), l.Value, l.Unit, l.Stat, l.N)
	}
	if err := scorecard.Append(flags.Arg(1), report.lines...); err != nil {
		fmt.Fprintln(stderr, "forge-dev-loop mutants:", err)
		return 1
	}
	return 0
}

// readMutants reads an outcomes.json into the report's lines under run and commit, and the
// missed mutants. It refuses a run that has not ended, a baseline that did not pass, a mutant
// of another crate, and counts that differ from the outcomes they summarise.
func readMutants(data []byte, run, commit string) (mutantReport, error) {
	var o outcomes
	if err := json.Unmarshal(data, &o); err != nil {
		return mutantReport{}, err
	}
	if o.Version == "" {
		return mutantReport{}, errors.New("no cargo_mutants_version: not an outcomes.json of cargo-mutants")
	}
	if o.EndTime == nil {
		return mutantReport{}, errors.New("the run has no end time: it was stopped, or is still running")
	}
	counts := map[string]int{}
	baselines := 0
	type located struct {
		m    mutant
		name string
	}
	var missed []located
	for _, out := range o.Outcomes {
		var name string
		if json.Unmarshal(out.Scenario, &name) == nil {
			if name != "Baseline" {
				return mutantReport{}, fmt.Errorf("an unknown scenario %q", name)
			}
			if out.Summary != summarySuccess {
				return mutantReport{}, fmt.Errorf("the unmutated baseline ended %s, so no mutant's result means anything", out.Summary)
			}
			baselines++
			continue
		}
		var s struct {
			Mutant *mutant `json:"Mutant"`
		}
		if err := json.Unmarshal(out.Scenario, &s); err != nil || s.Mutant == nil {
			return mutantReport{}, fmt.Errorf("a scenario that is neither the baseline nor a mutant: %s", out.Scenario)
		}
		if s.Mutant.Package != mutantsPackage {
			return mutantReport{}, fmt.Errorf("the mutant %q is in %s, not %s", s.Mutant.Name, s.Mutant.Package, mutantsPackage)
		}
		switch out.Summary {
		case summaryCaught, summaryUnviable, summaryTimeout:
		case summarySuccess, summaryFailure:
			// cargo-mutants gives a mutant these only when the run itself went wrong. No line
			// holds them, so a report that counted them would hide them.
			return mutantReport{}, fmt.Errorf("the mutant %q ended %s, which is not a result of a test run", s.Mutant.Name, out.Summary)
		case summaryMissed:
			missed = append(missed, located{*s.Mutant, s.Mutant.Name})
		default:
			return mutantReport{}, fmt.Errorf("the mutant %q has an unknown summary %q", s.Mutant.Name, out.Summary)
		}
		counts[out.Summary]++
	}
	if baselines == 0 && o.TotalMutants > 0 {
		return mutantReport{}, errors.New("no baseline: a run with --baseline skip is not a report")
	}
	for _, c := range []struct {
		summary string
		total   int
	}{{summaryCaught, o.Caught}, {summaryMissed, o.Missed}, {summaryUnviable, o.Unviable}, {summaryTimeout, o.Timeout}, {summarySuccess, o.Success}} {
		if counts[c.summary] != c.total {
			return mutantReport{}, fmt.Errorf("%d outcome(s) are %s but the counts say %d", counts[c.summary], c.summary, c.total)
		}
	}
	listed := 0
	for _, n := range counts {
		listed += n
	}
	if listed != o.TotalMutants {
		return mutantReport{}, fmt.Errorf("%d mutant outcome(s) but the counts say %d mutants", listed, o.TotalMutants)
	}
	if o.TotalMutants == 0 {
		return mutantReport{}, errors.New("no mutant was tested")
	}

	slices.SortStableFunc(missed, func(a, b located) int {
		if c := strings.Compare(a.m.File, b.m.File); c != 0 {
			return c
		}
		if a.m.Span.Start.Line != b.m.Span.Start.Line {
			return a.m.Span.Start.Line - b.m.Span.Start.Line
		}
		return a.m.Span.Start.Column - b.m.Span.Start.Column
	})
	report := mutantReport{}
	for _, m := range missed {
		report.missed = append(report.missed, m.name)
	}
	// The missed share is of the mutants a test could judge: caught, missed and timed out. An
	// unviable mutant did not build, so no test saw it.
	judged := o.Caught + o.Missed + o.Timeout
	if judged == 0 {
		// Every mutant failed to build, which is what a broken scratch copy looks like. Zero
		// missed would then read as a clean report.
		return mutantReport{}, fmt.Errorf("no test judged any of the %d mutant(s): all were unviable", o.TotalMutants)
	}
	share := math.Round(1000*float64(o.Missed)/float64(judged)) / 10
	at := *o.EndTime
	count := func(name string, value int) scorecard.Line {
		return scorecard.Line{Metric: mutantsPrefix + name, Value: float64(value), Unit: "count", Stat: "value", N: o.TotalMutants}
	}
	report.lines = []scorecard.Line{
		count("caught", o.Caught),
		count("missed", o.Missed),
		count("unviable", o.Unviable),
		count("timeout", o.Timeout),
		{Metric: mutantsPrefix + "missed_share", Value: share, Unit: "percent", Stat: "value", N: judged},
	}
	for i := range report.lines {
		report.lines[i].Run = run
		report.lines[i].Commit = commit
		report.lines[i].At = at.UTC()
	}
	return report, nil
}
