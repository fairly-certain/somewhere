package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// rescore scores a stored run again under the oracle as it is now and writes the result
// beside the record, which it never changes. A model run's friction is derived again from
// its hook's report. A task file changed since the run, which report --recompute refuses,
// is what rescore is for: the run is scored under the new file. A run still recording into
// the directory holds its lock, and rescore waits for it to end.
func TestRescoreScoresStoredRunsUnderTheCurrentOracle(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "20261108T000000Z", "machine-delete-named", "mcp", "warm-1")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "internal", "eval", "testdata", "baseline", "20261129T172631Z", "machine-delete-named", "mcp", "warm-1"))); err != nil {
		t.Fatal(err)
	}
	// The scripted baseline run, as a model run whose hook reported its friction.
	report, err := os.ReadFile(filepath.Join("..", "..", "internal", "eval", "testdata", "hook-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var hook eval.HookReport
	if err := json.Unmarshal(report, &hook); err != nil {
		t.Fatal(err)
	}
	records, _, err := eval.ReadRecords(dir)
	if err != nil || len(records) != 1 {
		t.Fatalf("%d records: %v", len(records), err)
	}
	stored := records[0]
	stored.Pins.Model, stored.Friction = hook.Model, hook.Friction
	if err := stored.Write(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, eval.HookReportFile), report, 0o600); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(filepath.Join(dir, eval.RecordFile))
	if err != nil {
		t.Fatal(err)
	}
	rescore := func(args ...string) (eval.Rescored, string) {
		t.Helper()
		var out bytes.Buffer
		if err := run(t.Context(), append([]string{"rescore", "--state", state}, args...), &out); err != nil {
			t.Fatalf("rescore %v: %v\n%s", args, err, out.String())
		}
		after, err := os.ReadFile(filepath.Join(dir, eval.RecordFile))
		if err != nil || !bytes.Equal(after, record) {
			t.Fatalf("rescore %v changed record.json: %v", args, err)
		}
		data, err := os.ReadFile(filepath.Join(dir, eval.RescoredFile))
		if err != nil {
			t.Fatal(err)
		}
		var r eval.Rescored
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		return r, out.String()
	}

	r, out := rescore()
	if !r.Measures.Equal(stored.Measures) || r.Task != stored.Pins.Task || r.Oracle == "" || r.Rescored.IsZero() {
		t.Errorf("the same oracle scored the run differently: %+v", r)
	}
	if f := r.Friction; f == nil || f.StepsToFirstRightAction == nil || *f.StepsToFirstRightAction != 4 || f.Context == nil {
		t.Errorf("the friction was not derived again from the hook's report: %+v", f)
	}
	for _, want := range []string{"1 runs rescored", "machine-delete-named  mcp", "model-x: correct 1/1 -> 1/1, quality 1/1 -> 1/1"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}

	// A task file changed since the run: its oracle now also expects a facts read.
	tasks := t.TempDir()
	if err := os.CopyFS(tasks, os.DirFS(filepath.Join("..", "..", "internal", "eval", "tasks"))); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(tasks, "machine-delete-named.yaml")
	data, err := os.ReadFile(file) // #nosec G304 -- the test's own copy.
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(data), "capabilities: [machine.delete.v1]", "capabilities: [machine.delete.v1, facts.observe.v1]", 1)
	if err := os.WriteFile(file, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	r, out = rescore("--tasks", tasks)
	if r.Task == stored.Pins.Task || r.Measures.Quality || !r.Measures.Correct || len(r.Measures.ToolSelection.Missing) != 1 {
		t.Errorf("the changed task file did not score the run: %+v", r)
	}
	if !strings.Contains(out, "model-x: correct 1/1 -> 1/1, quality 1/1 -> 0/1") {
		t.Errorf("the output lacks the model's quality change:\n%s", out)
	}

	held, err := lock(filepath.Join(state, stateLock))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if err := run(t.Context(), []string{"rescore", "--state", state}, &bytes.Buffer{}); !errors.Is(err, errLocked) {
		t.Errorf("rescore of a directory a run records into: %v", err)
	}
}
