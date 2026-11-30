package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// The fixture is the outcomes.json of a real cargo-mutants 27.1.0 run over
// core/kernel/src/cursor.rs on 17 November 2026, with each argv's absolute cargo path cut to
// cargo: ten mutants, four caught, two missed and four unviable.
const mutantsFixture = "testdata/mutants/outcomes.json"

func fixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(mutantsFixture)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// edited is the fixture with edit applied to its decoded JSON.
func edited(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(fixture(t), &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A real run's counts become one line each, and the missed share of the mutants a test judged.
func TestMutantsLinesFromARealRun(t *testing.T) {
	report, err := readMutants(fixture(t), scorecard.RunMutants, "4025b0d0")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		"quality.mutants.kernel.caught@mutants":       4,
		"quality.mutants.kernel.missed@mutants":       2,
		"quality.mutants.kernel.unviable@mutants":     4,
		"quality.mutants.kernel.timeout@mutants":      0,
		"quality.mutants.kernel.missed_share@mutants": 33.3,
	}
	if len(report.lines) != len(want) {
		t.Fatalf("lines: %+v", report.lines)
	}
	for _, l := range report.lines {
		if v, ok := want[l.Key()]; !ok || v != l.Value {
			t.Errorf("%s = %g, want %g", l.Key(), l.Value, v)
		}
		if l.Commit != "4025b0d0" || l.At.IsZero() {
			t.Errorf("%s: commit %q, at %v", l.Key(), l.Commit, l.At)
		}
	}
	wantMissed := []string{
		"core/kernel/src/cursor.rs:31:21: replace + with * in Seq::next",
		"core/kernel/src/cursor.rs:31:21: replace + with - in Seq::next",
	}
	if !slices.Equal(report.missed, wantMissed) {
		t.Errorf("missed: %q", report.missed)
	}
}

// A trial records under its own run kind, which no threshold holds.
func TestMutantsTrialHasItsOwnRunKind(t *testing.T) {
	report, err := readMutants(fixture(t), scorecard.RunMutantsTrial, "c")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range report.lines {
		if l.Run != scorecard.RunMutantsTrial {
			t.Errorf("%s is under %s", l.Metric, l.Run)
		}
	}
}

// A run that is not a whole, honest report is refused.
func TestMutantsRefusesAnIncompleteOrInconsistentRun(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"stopped":         {func(d map[string]any) { d["end_time"] = nil }, "no end time"},
		"not cargo":       {func(d map[string]any) { delete(d, "cargo_mutants_version") }, "cargo_mutants_version"},
		"counts disagree": {func(d map[string]any) { d["missed"] = 1.0 }, "MissedMutant but the counts say 1"},
		"total disagrees": {func(d map[string]any) { d["total_mutants"] = 11.0 }, "the counts say 11 mutants"},
		"baseline failed": {func(d map[string]any) { outcome(d, 0)["summary"] = "Failure" }, "baseline ended Failure"},
		"baseline skipped": {func(d map[string]any) {
			d["outcomes"] = d["outcomes"].([]any)[1:]
		}, "no baseline"},
		"another crate": {func(d map[string]any) {
			outcome(d, 1)["scenario"].(map[string]any)["Mutant"].(map[string]any)["package"] = "sw-store"
		}, "in sw-store, not sw-kernel"},
		"unknown summary": {func(d map[string]any) { outcome(d, 1)["summary"] = "Exploded" }, `unknown summary "Exploded"`},
		"a mutant failed": {func(d map[string]any) { outcome(d, 1)["summary"] = "Failure" }, "ended Failure, which is not a result"},
		"nothing built": {func(d map[string]any) {
			for i := 1; i < len(d["outcomes"].([]any)); i++ {
				outcome(d, i)["summary"] = "Unviable"
			}
			d["caught"], d["missed"], d["unviable"] = 0.0, 0.0, 10.0
		}, "no test judged any of the 10 mutant(s)"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readMutants(edited(t, c.edit), scorecard.RunMutants, "c")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func outcome(d map[string]any, i int) map[string]any {
	return d["outcomes"].([]any)[i].(map[string]any)
}

// The command appends the stamped lines and writes the missed list a line each.
func TestMutantsCommandWritesTheScorecardAndTheMissedList(t *testing.T) {
	dir := t.TempDir()
	card, missed := filepath.Join(dir, "card.jsonl"), filepath.Join(dir, "missed.txt")
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"mutants", "--commit", "4025b0d0", "--missed", missed, mutantsFixture, card}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	lines, err := scorecard.Read(card)
	if err != nil || len(lines) != 5 {
		t.Fatalf("scorecard: %v, %+v", err, lines)
	}
	if !strings.Contains(stdout.String(), "quality.mutants.kernel.missed@mutants = 2 count") {
		t.Errorf("stdout: %s", stdout.String())
	}
	list, err := os.ReadFile(missed)
	if err != nil || strings.Count(string(list), "\n") != 2 {
		t.Errorf("missed list: %v, %q", err, list)
	}
	if code := run(t.Context(), []string{"mutants", mutantsFixture, card}, &stdout, &stderr); code != 2 {
		t.Errorf("no --commit: exit %d", code)
	}
}
