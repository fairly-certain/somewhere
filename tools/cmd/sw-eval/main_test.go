package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// Every task file runs in scripted mode against a scratch forged-harness on the fake kind,
// on both surfaces, cold and then warm: each task the harness serves meets its oracle with
// full quality, every record's measures are computed again from its exported files alone
// and match, and forge-eval report --recompute agrees. A task whose agent calls a
// capability the harness's registry does not describe, or reads a View it does not serve,
// is not served: it is logged with what it lacks and still recomputes from its exports. It
// is the CI run of the baseline's tasks; its elapsed time is logged.
func TestEveryTaskMeetsItsOracleFromItsExportsAlone(t *testing.T) {
	started := time.Now()
	tasks, dataset, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	pins, err := eval.BuildPins(dataset)
	if err != nil {
		t.Fatal(err)
	}
	binary := harnessBinary(t)
	if pins.Daemon, err = harnessBuild(t.Context(), binary); err != nil {
		t.Fatal(err)
	}
	lacks := lacking(t, binary, tasks)
	state := t.TempDir()
	dir := filepath.Join(state, "run")
	h := harness{binary: binary, mode: eval.ModeScripted, trials: 1, pins: pins, log: io.Discard}
	records, err := h.runAll(t.Context(), tasks, dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := 0; len(records) == want {
		t.Fatal("no runs")
	}
	for _, r := range records {
		m := r.Measures
		name := r.Task + " " + r.Surface + " " + r.Temperature
		if missing := lacks[r.Task]; len(missing) > 0 {
			t.Logf("%s is not served: the harness lacks %s; correct %v", name, strings.Join(missing, ", "), m.Correct)
			continue
		}
		if r.Error != "" {
			t.Errorf("%s: %s", name, r.Error)
		}
		if r.Tokens.Status != eval.TokensNotApplicable || r.Pins.Prompt != "none" || r.Pins.Protocols["atif"] == "" || r.Pins.Task == "" {
			t.Errorf("%s pins %+v, tokens %+v", name, r.Pins, r.Tokens)
		}
		if e := m.Efficiency; e.ViewReads == 0 || e.ReadBytes == 0 || e.Intents == 0 || e.ToolExecutions != e.Intents+e.ViewReads || e.PayloadBytes != e.ResultBytes+e.ReadBytes {
			t.Errorf("%s efficiency %+v", name, m.Efficiency)
		}
		if !m.Correct || !m.Quality {
			t.Errorf("%s: correct %v, quality %v: %+v", name, m.Correct, m.Quality, m)
		}
		if m.Efficiency.TimeToEvidenceMS == nil || *m.Efficiency.TimeToEvidenceMS > m.Efficiency.LatencyMS {
			t.Errorf("%s: time to evidence %v of %d ms", name, m.Efficiency.TimeToEvidenceMS, m.Efficiency.LatencyMS)
		}
		if len(r.Skipped) != 0 {
			t.Errorf("%s: the surface had no tool for %v", name, r.Skipped)
		}
	}
	if len(records) != 4*len(tasks) {
		t.Errorf("%d records for %d tasks", len(records), len(tasks))
	}

	// The measures again, from each directory's files alone.
	read, dirs, err := eval.ReadRecords(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != len(records) {
		t.Fatalf("%d records read back of %d", len(read), len(records))
	}
	if err := recomputeAll(read, dirs); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"report", "--recompute", dir}, &out); err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		if !strings.Contains(out.String(), task.Name) {
			t.Errorf("the report has no %s:\n%s", task.Name, out.String())
		}
	}
	t.Logf("%d runs in %s\n%s", len(records), time.Since(started).Round(time.Millisecond), out.String())
}

// A model hook is given the objective, the delegation and the scratch daemon, here as
// forge's default socket under a scratch home; its tokens come from its own report, with
// its source, and are unavailable when it reports none. A hook that calls nothing leaves a
// run that meets no oracle fact.
func TestAModelHooksTokensComeFromItsReport(t *testing.T) {
	tasks, dataset, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	pins, err := eval.BuildPins(dataset)
	if err != nil {
		t.Fatal(err)
	}
	networkDiag := tasks[slices.IndexFunc(tasks, func(task eval.Task) bool { return task.Name == "network-failure-diagnosis" })]
	fixture, err := filepath.Abs(filepath.Join("..", "..", "internal", "eval", "testdata", "hook-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	reporting := `test -S "$SOMEWHERE_EVAL_HOME/.local/state/somewhere/sw-api.sock" && test -n "$SOMEWHERE_EVAL_DELEGATION" &&
case "$SOMEWHERE_EVAL_OBJECTIVE" in *apple/int-9420*) ;; *) exit 3;; esac &&
cp '` + fixture + `' "$SOMEWHERE_EVAL_REPORT"`
	for hook, want := range map[string]string{reporting: eval.TokensReported, "true": eval.TokensUnavailable} {
		h := harness{binary: harnessBinary(t), mode: eval.ModeModel, hook: hook, trials: 1, surface: eval.SurfaceMCP, pins: pins, log: io.Discard}
		records, err := h.runAll(t.Context(), []eval.Task{networkDiag}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range records {
			if r.Error != "" || r.Tokens.Status != want || r.Measures.Correct || r.Measures.Efficiency.Intents != 0 {
				t.Errorf("%q: %+v, error %q", hook, r.Tokens, r.Error)
			}
			if want == eval.TokensReported && (*r.Tokens.Input != 1500 || *r.Tokens.CachedInput != 1000 || r.Pins.Model != "model-x" || r.Pins.Harness != "hook-y") {
				t.Errorf("the reported run: %+v %+v", r.Tokens, r.Pins)
			}
			if r.Pins.Prompt != eval.Digest(networkDiag.Objective) {
				t.Errorf("prompt pin %q", r.Pins.Prompt)
			}
			// The harness keeps the friction the hook reported beside the measures.
			if reported := want == eval.TokensReported; (r.Friction != nil) != reported ||
				reported && (r.Friction.BeforeFirstForgeCall != 12 || r.Friction.Refusals["SW_DAEMON_NOT_INSTALLED"] != 1) {
				t.Errorf("%q: friction %+v", hook, r.Friction)
			}
		}
	}
}

// lacking is what the harness lacks for each task: the capabilities its agent calls that
// the registry does not describe and the Views it reads that the daemon does not serve,
// asked of one scratch harness.
func lacking(t *testing.T, binary string, tasks []eval.Task) map[string][]string {
	t.Helper()
	root, err := newScratchRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.close() }()
	s, err := newScratch(root, binary, eval.Task{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if err := s.start(); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, task := range tasks {
		for _, step := range task.Agent {
			var path, what string
			switch {
			case step.Call != "":
				path, what = "/v1/views/registry?capability="+step.Call, step.Call
			case strings.HasPrefix(step.Read, "sw://views/"):
				name, _, _ := strings.Cut(strings.TrimPrefix(step.Read, "sw://views/"), "?")
				path, what = "/v1/views/"+name, "the "+name+" View"
			default:
				continue
			}
			var body json.RawMessage
			if err := s.get(t.Context(), path, &body); err != nil && (strings.Contains(err.Error(), "_UNKNOWN") || strings.Contains(err.Error(), "unknown-capability")) {
				out[task.Name] = append(out[task.Name], what)
			}
		}
	}
	return out
}

// harnessBinary is forged-harness, skipping the test when $SOMEWHERE_SWD_HARNESS is unset
// unless SOMEWHERE_GATES_REQUIRED=1, as the gates do: make eval-quick builds it.
func harnessBinary(t *testing.T) string {
	t.Helper()
	path := os.Getenv(harnessEnv)
	if path == "" {
		if os.Getenv("SOMEWHERE_GATES_REQUIRED") == "1" {
			t.Fatalf("%s is unset and SOMEWHERE_GATES_REQUIRED=1", harnessEnv)
		}
		t.Skipf("%s is unset: make eval-quick runs the tasks against forged-harness", harnessEnv)
	}
	return path
}

// report and scorecard without a directory read the newest run folder by the time it is
// named for, a later suffix of the same second after an earlier one, and never a folder
// people keep beside the runs: on 8 November eval-quick scored validate-standalone, which
// sorted after every run.
func TestTheLatestRunIsTheNewestRunFolder(t *testing.T) {
	state := t.TempDir()
	if _, err := latestRun(state); err == nil {
		t.Error("an empty state has a latest run")
	}
	for _, name := range []string{"validate-standalone", "zz-notes", "20261108T010203Z-x"} {
		if err := os.Mkdir(filepath.Join(state, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if latest, err := latestRun(state); err == nil {
		t.Errorf("a state of other folders has the latest run %s", latest)
	}
	for _, name := range []string{"20261107T235959Z", "20261108T010203Z", "20261108T010203Z-2", "20261108T010203Z-10", "20261108T010202Z-11"} {
		if err := os.Mkdir(filepath.Join(state, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if latest, err := latestRun(state); err != nil || latest != filepath.Join(state, "20261108T010203Z-10") {
		t.Errorf("the latest run is %s: %v", latest, err)
	}
}

// A run asked with --print-dir prints only the directory it made, which holds its records:
// eval-quick scores exactly that directory.
func TestARunPrintsTheDirectoryItMade(t *testing.T) {
	binary := harnessBinary(t)
	state := t.TempDir()
	if err := os.Mkdir(filepath.Join(state, "validate-standalone"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"run", "--task", "machine-delete-named", "--surface", "mcp", "--trials", "1",
		"--state", state, "--harness", binary, "--print-dir"}, &out); err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSuffix(out.String(), "\n")
	if strings.Contains(dir, "\n") || filepath.Dir(dir) != state {
		t.Fatalf("the run printed %q", out.String())
	}
	if records, _, err := eval.ReadRecords(dir); err != nil || len(records) != 2 {
		t.Errorf("%s holds %d records: %v", dir, len(records), err)
	}
	if latest, err := latestRun(state); err != nil || latest != dir {
		t.Errorf("the latest run is %s, not %s: %v", latest, dir, err)
	}
}

// The commands refuse what they cannot run.
func TestTheCommandsRefuseWhatTheyCannotRun(t *testing.T) {
	for _, args := range [][]string{
		{}, {"measure"}, {"run"}, {"run", "--all", "--task", "machine-wake-readiness"}, {"run", "--all", "--mode", "model"},
		{"run", "--task", "weather"}, {"report", filepath.Join(t.TempDir(), "none")},
		{"run", "--all", "--harness", ""},
	} {
		if err := run(t.Context(), args, io.Discard); err == nil {
			t.Errorf("forge-eval %v ran", args)
		}
	}
	if _, err := os.Stat(defaultState()); err == nil && !strings.Contains(defaultState(), filepath.Join(".local", "state", "somewhere", "eval")) {
		t.Errorf("the default state %s", defaultState())
	}
}
