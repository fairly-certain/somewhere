package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeScorecard(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scorecard.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const (
	liveA1 = `{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","passed":true,"wall_ms":400000,"items":80,"workspace":{"tool_exec_ms":1000,"verify_wall_ms":9000,"spill_to_disk_count":0,"tool_error_count":1,"estimated_usd":1.5}}`
	liveA2 = `{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","passed":true,"wall_ms":420000,"items":82,"workspace":{"tool_exec_ms":1200,"verify_wall_ms":9400,"spill_to_disk_count":0,"tool_error_count":1,"estimated_usd":1.7}}`
	metric = `{"metric":"eval.correct","value":1,"unit":"ratio","stat":"mean","n":3,"run":"eval-scripted","os":"linux"}`
)

// A scorecard compared with itself has no deltas and no regressions, live rows and metric
// lines alike, and the medians are aggregated across trials.
func TestCompareAScorecardWithItselfIsClean(t *testing.T) {
	t.Parallel()
	path := writeScorecard(t, liveA1, liveA2, metric)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"compare", "--fail-on-regression", path, path}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	text := out.String()
	for _, want := range []string{"turn8 · firecracker · opus  (trials 2 -> 2)", "eval.correct (mean) · eval-scripted · linux", "410000", "2 groups, no regressions"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}

	out.Reset()
	if err := run(t.Context(), []string{"compare", "-json", path, path}, &out); err != nil {
		t.Fatal(err)
	}
	var report CompareReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Regressions != 0 || len(report.Groups) != 2 {
		t.Fatalf("%+v", report)
	}
	g := report.Groups[1]
	if g.Task != "turn8" || *g.Baseline.PassRate != 1 || g.Baseline.Metrics["wall_ms"].Median != 410000 || g.Baseline.Metrics["wall_ms"].Min != 400000 {
		t.Fatalf("%+v", g)
	}
	for metric, d := range g.Deltas {
		if d != 0 {
			t.Errorf("%s delta %v", metric, d)
		}
	}
}

// A candidate that fails a trial, spills, errors more or slows its tools beyond the threshold
// regresses, and --fail-on-regression turns that into an error; within the threshold it does not.
func TestCompareFindsRegressions(t *testing.T) {
	t.Parallel()
	baseline := writeScorecard(t, liveA1)
	worse := writeScorecard(t,
		`{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","passed":false,"wall_ms":400000,"workspace":{"tool_exec_ms":1300,"verify_wall_ms":9100,"spill_to_disk_count":2,"tool_error_count":3}}`)
	var out bytes.Buffer
	err := run(t.Context(), []string{"compare", baseline, worse, "--fail-on-regression"}, &out)
	if err == nil || !strings.Contains(err.Error(), "4 regressions") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"pass_rate fell 1.00 -> 0.00", "spill_count rose 0 -> 2", "tool_errors rose 1 -> 3", "tool_exec_ms rose 30.0%"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	// Under a looser threshold, the slower tools pass; without the flag nothing fails.
	out.Reset()
	if err := run(t.Context(), []string{"compare", "--threshold-pct", "50", baseline, worse}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "tool_exec_ms rose") || !strings.Contains(out.String(), "3 regressions") {
		t.Errorf("%s", out.String())
	}
}

// A group present in the baseline but missing from the candidate is a regression;
// a brand-new candidate-only group is reported with zero regressions; bad input is refused.
func TestCompareReportsAbsentGroupsAndRefusesBadInput(t *testing.T) {
	t.Parallel()
	a := writeScorecard(t, liveA1)
	b := writeScorecard(t, metric)
	var out bytes.Buffer
	err := run(t.Context(), []string{"compare", "--fail-on-regression", a, b}, &out)
	if err == nil || !strings.Contains(err.Error(), "1 regressions") {
		t.Fatalf("expected missing baseline group to fail regression check: err=%v\n%s", err, out.String())
	}
	for _, want := range []string{"absent from the candidate", "absent from the baseline", "missing candidate group present in baseline"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	for _, args := range [][]string{
		{"compare", a},
		{"compare", a, writeScorecard(t, `{"neither":true}`)},
		{"compare", a, writeScorecard(t, `{"schema":"forge-eval.live.v1","task":"t"}`)},
		{"compare", a, writeScorecard(t, "")},
		{"compare", "--threshold-pct", "-1", a, a},
	} {
		if err := run(t.Context(), args, &out); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestCompareMissingCandidateGroupFailsRegressionCheck(t *testing.T) {
	t.Parallel()
	baseline := writeScorecard(t, liveA1, metric)
	candidate := writeScorecard(t, metric)
	var out bytes.Buffer
	err := run(t.Context(), []string{"compare", "--fail-on-regression", "-json", baseline, candidate}, &out)
	if err == nil || !strings.Contains(err.Error(), "1 regressions") {
		t.Fatalf("expected missing candidate group regression: err=%v\n%s", err, out.String())
	}
	var report CompareReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Regressions != 1 || len(report.Groups) != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	var missing Comparison
	for _, g := range report.Groups {
		if g.Task == "turn8" {
			missing = g
		}
	}
	if missing.Baseline == nil || missing.Candidate != nil {
		t.Fatalf("expected baseline-only group for turn8: %+v", missing)
	}
	if len(missing.Regressions) != 1 || missing.Regressions[0] != "missing candidate group present in baseline" {
		t.Fatalf("unexpected regressions: %+v", missing.Regressions)
	}
}

func TestCompareNewCandidateOnlyGroupHasZeroRegressions(t *testing.T) {
	t.Parallel()
	baseline := writeScorecard(t, liveA1)
	candidate := writeScorecard(t, liveA1, metric)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"compare", "--fail-on-regression", "-json", baseline, candidate}, &out); err != nil {
		t.Fatalf("brand-new candidate group must not regress: err=%v\n%s", err, out.String())
	}
	var report CompareReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Regressions != 0 || len(report.Groups) != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	var added Comparison
	for _, g := range report.Groups {
		if g.Task == "eval.correct (mean)" {
			added = g
		}
	}
	if added.Baseline != nil || added.Candidate == nil || len(added.Regressions) != 0 {
		t.Fatalf("unexpected candidate-only group: %+v", added)
	}
}

func TestStatOfTakesTheMiddleOfAnEvenCount(t *testing.T) {
	t.Parallel()
	if s := statOf([]float64{4, 1, 3, 2}); s.Median != 2.5 || s.Min != 1 || s.Max != 4 || s.N != 4 {
		t.Errorf("%+v", s)
	}
}

// --round keeps only the live rows of the named rounds, so rounds are compared one at a time.
func TestCompareFiltersByRound(t *testing.T) {
	t.Parallel()
	path := writeScorecard(t,
		`{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","round":"r3","passed":true,"wall_ms":300000}`,
		`{"schema":"forge-eval.live.v1","task":"turn8","environment":"firecracker","model":"opus","round":"r4","passed":true,"wall_ms":500000}`)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"compare", "-json", "--round", "r4", path, path}, &out); err != nil {
		t.Fatal(err)
	}
	var report CompareReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Groups) != 1 || report.Groups[0].Baseline.Trials != 1 || report.Groups[0].Baseline.Metrics["wall_ms"].Median != 500000 {
		t.Fatalf("%+v", report.Groups)
	}
	// Each side may name its own round: r3 against r4 of one file is a wall-time delta.
	out.Reset()
	if err := run(t.Context(), []string{"compare", "-json", "--baseline-round", "r3", "--candidate-round", "r4", path, path}, &out); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Groups[0].Deltas["wall_ms"] != 200000 {
		t.Fatalf("%+v", report.Groups[0].Deltas)
	}
	if err := run(t.Context(), []string{"compare", "--round", "r9", path, path}, &out); err == nil {
		t.Error("a round with no rows compared")
	}
}
