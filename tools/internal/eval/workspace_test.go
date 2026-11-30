package eval

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The first-try patch rate is derived from the counts, and only from a positive count of
// attempts.
func TestWorkspaceMetricsDeriveTheFirstTryRate(t *testing.T) {
	attempts, first := 4, 3
	w := &WorkspaceMetrics{PatchAttempts: &attempts, PatchFirstTryCount: &first}
	w.Derive()
	if w.PatchFirstTryRate == nil || *w.PatchFirstTryRate != 0.75 {
		t.Fatalf("rate %v", w.PatchFirstTryRate)
	}
	zero := 0
	none := &WorkspaceMetrics{PatchAttempts: &zero, PatchFirstTryCount: &zero}
	none.Derive()
	if none.PatchFirstTryRate != nil {
		t.Error("a rate of no attempts")
	}
	var absent *WorkspaceMetrics
	absent.Derive() // a nil metrics derives nothing and does not panic
}

// A record without workspace metrics serialises exactly as before: the member is omitted.
func TestARecordWithoutWorkspaceMetricsOmitsThem(t *testing.T) {
	text, err := json.Marshal(Record{Run: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "workspace") {
		t.Errorf("%s", text)
	}
	var report HookReport
	if err := json.Unmarshal([]byte(`{"model":"m","workspace":{"tool_exec_ms":12,"spill_to_disk_count":0}}`), &report); err != nil {
		t.Fatal(err)
	}
	if report.Workspace == nil || *report.Workspace.ToolExecMS != 12 || *report.Workspace.SpillToDiskCount != 0 {
		t.Errorf("%+v", report.Workspace)
	}
}

// Live rows round-trip through a scorecard file, stamped with their schema and their rate
// derived; rows of another schema and metric lines are skipped, and an incomplete row is
// refused.
func TestLiveRowsRoundTripThroughAScorecard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "live.jsonl")
	attempts, first := 2, 2
	row := LiveRow{Task: "turn8", Environment: "firecracker", Model: "claude-opus-5-5", Passed: true, WallMS: 426000,
		Workspace: &WorkspaceMetrics{PatchAttempts: &attempts, PatchFirstTryCount: &first}}
	if err := AppendLiveRows(path, row); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"metric":"eval.correct","value":1,"unit":"ratio","stat":"mean","n":1,"run":"eval-scripted"}` + "\n\n")
	_ = f.Close()
	data, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = data.Close() }()
	rows, err := ReadLiveRows(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Schema != LiveSchema || rows[0].Workspace.PatchFirstTryRate == nil || *rows[0].Workspace.PatchFirstTryRate != 1 {
		t.Fatalf("%+v", rows)
	}
	if err := AppendLiveRows(path, LiveRow{Task: "turn8"}); err == nil || !strings.Contains(err.Error(), "environment, model") {
		t.Errorf("incomplete row: %v", err)
	}
}

// Public Tier 2 eval task definitions under evals/tasks/ must stay provider-agnostic so the
// same task runs across direct-host, Firecracker, Boat.dev, Exe and future providers without
// hardcoded cloud snapshot IDs, sandbox IDs or provider API URLs.
func TestPublicEvalTasksRemainProviderAgnostic(t *testing.T) {
	tasksDir := filepath.Join("..", "..", "..", "evals", "tasks")
	forbidden := regexp.MustCompile(`(boat\.dev|compute\.googleapis\.com|\bbx_[a-z0-9]+|app-boat-|fgsnap-)`)
	checked := 0
	err := filepath.WalkDir(tasksDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() && d.Name() == "private" {
			return filepath.SkipDir
		}
		if d.IsDir() || (!strings.HasSuffix(d.Name(), ".yaml") && !strings.HasSuffix(d.Name(), ".yml")) {
			return nil
		}
		checked++
		data, readErr := os.ReadFile(path) // #nosec G304 -- repo-owned public eval task file under evals/tasks/.
		if readErr != nil {
			return readErr
		}
		if match := forbidden.Find(data); match != nil {
			t.Errorf("%s couples to a provider-specific identifier or URL (%q); keep public eval tasks provider-agnostic", path, match)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", tasksDir, err)
	}
	if checked == 0 {
		t.Fatalf("no public eval task YAML files found under %s", tasksDir)
	}
}
