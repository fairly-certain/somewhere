package eval

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// p50 needs one value and p95 twenty: a smaller sample reports no p95 rather than a
// maximum dressed as one.
func TestPercentilesNeedTheSampleToSupportThem(t *testing.T) {
	values := []float64{5, 1, 3}
	if p50, ok := Percentile(values, 50); !ok || p50 != 3 {
		t.Errorf("p50 %v %v", p50, ok)
	}
	if _, ok := Percentile(values, 95); ok {
		t.Error("p95 of three values")
	}
	var twenty []float64
	for i := range 20 {
		twenty = append(twenty, float64(i+1))
	}
	if p95, ok := Percentile(twenty, 95); !ok || p95 != 19 {
		t.Errorf("p95 of twenty %v %v", p95, ok)
	}
	if _, ok := Percentile(nil, 50); ok {
		t.Error("p50 of nothing")
	}
}

// Tokens come only from a hook's report with its source; without one they are
// unavailable, never estimated.
func TestTokensComeOnlyFromTheHooksReport(t *testing.T) {
	if got := TokensOf(nil); got.Status != TokensUnavailable || got.Input != nil {
		t.Errorf("no report: %+v", got)
	}
	input, output := int64(1200), int64(300)
	r := &HookReport{Model: "m"}
	r.Tokens = &struct {
		Source      string `json:"source"`
		Input       *int64 `json:"input"`
		CachedInput *int64 `json:"cached_input"`
		Output      *int64 `json:"output"`
	}{Source: "harness usage", Input: &input, Output: &output}
	if got := TokensOf(r); got.Status != TokensReported || *got.Input != 1200 || got.Source != "harness usage" || got.CachedInput != nil {
		t.Errorf("a report: %+v", got)
	}
	r.Tokens.Source = ""
	if got := TokensOf(r); got.Status != TokensUnavailable {
		t.Errorf("a report without its source: %+v", got)
	}
}

// The report groups runs by task, surface, mode and temperature, quality first.
func TestTheReportGroupsRuns(t *testing.T) {
	ms := int64(4)
	run := func(temperature string, correct bool) Record {
		return Record{Task: "a", Surface: SurfaceMCP, Mode: ModeScripted, Temperature: temperature, Tokens: Tokens{Status: TokensNotApplicable},
			Skipped: []string{"read sw://views/x"},
			Measures: Measures{Correct: correct, Quality: correct, ToolSelection: Selection{Correct: true}, Arguments: Ratio{1, 1},
				Coverage: Coverage{Required: Ratio{2, 2}}, Efficiency: Efficiency{PayloadBytes: 100, Intents: 2, LatencyMS: 10, TimeToEvidenceMS: &ms}}}
	}
	rows := Summarise([]Record{run(Warm, true), run(Cold, true), run(Cold, false)})
	if len(rows) != 2 || rows[0].Temperature != Cold || rows[0].Runs != 2 || rows[0].Correct != 1 || rows[0].Coverage != (Ratio{4, 4}) {
		t.Fatalf("rows %+v", rows)
	}
	var out bytes.Buffer
	if err := Report(&out, rows); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"correct", "no tool p50", "1/2", "10 ms / n<20", "4 ms / n<20", "not_applicable"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report has no %q:\n%s", want, out.String())
		}
	}
}

// A hook's report may carry the friction its harness saw; the record keeps it beside the
// measures, and the report shows it after them, with Forge's refusals by reason below.
func TestFrictionComesFromTheHooksReportAndIsReported(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "hook-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report HookReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	f := report.Friction
	if f == nil || f.Source != "opencode tool parts" || f.ToolCalls != 21 || f.FailedToolCalls != 3 || f.ForgeCalls != 3 ||
		f.BeforeFirstForgeCall != 12 || f.UnknownAttempts != 0 || f.Retries != 1 || f.GaveUp || f.RefusalCount() != 2 ||
		f.Refusals["SW_DAEMON_NOT_INSTALLED"] != 1 {
		t.Fatalf("friction %+v", f)
	}
	gaveUp := Friction{ToolCalls: 15, FailedToolCalls: 5, BeforeFirstForgeCall: 15, UnknownAttempts: 5, GaveUp: true,
		Refusals: map[string]int{"SW_MCP_ERROR": 5}}
	run := func(friction *Friction) Record {
		return Record{Task: "a", Surface: SurfaceMCP, Mode: ModeModel, Temperature: Cold, Tokens: TokensOf(&report), Friction: friction}
	}
	rows := Summarise([]Record{run(f), run(&gaveUp), run(nil)})
	if len(rows) != 1 || rows[0].Friction != 2 || rows[0].GaveUp != 1 || rows[0].Refusals["SW_MCP_ERROR"] != 5 || len(rows[0].ToolCalls) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	var out bytes.Buffer
	if err := Report(&out, rows); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"before Forge p50", "gave up", "1/2", "Forge refusals by reason", "SW_DAEMON_BUILD_MISSING", "SW_MCP_ERROR"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report has no %q:\n%s", want, out.String())
		}
	}
	// A run without friction, as a scripted one, reports none and writes none.
	out.Reset()
	if err := Report(&out, Summarise([]Record{run(nil)})); err != nil || strings.Contains(out.String(), "refusals") {
		t.Errorf("a run without friction: %v\n%s", err, out.String())
	}
	if text, err := json.Marshal(run(nil)); err != nil || strings.Contains(string(text), "friction") {
		t.Errorf("a record without friction writes %s", text)
	}
}

// hookFriction is the friction of the hook-report fixture.
func hookFriction(t *testing.T) *Friction {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "hook-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report HookReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	return report.Friction
}

// The hook reports the steps, times and successful Forge calls it saw; forge-eval derives
// the context before the first call from the grant's reads and the server instructions, and
// the steps and time to the first right action from the oracle. The fixture's session
// starts at 19:55:05: two tools/list pages were read before it, the agent read the machines
// View at 19:55:20, and its first Intent was accepted at 19:56:01; a read after that does
// not count. Its first Forge call deletes a machine, but its answer was lost; its first
// successful Forge call stops a machine, which the oracle does not expect; its second
// deletes one, at step 4.
func TestDeriveFrictionFindsTheContextAndTheFirstRightAction(t *testing.T) {
	const principal = "agent:forge-eval/test"
	f := hookFriction(t)
	if f.Steps != 9 || *f.SessionStartMS != 1794081305000 || *f.WallMS != 120000 || *f.TimeToFirstForgeCallMS != 30000 ||
		*f.FirstStepPromptTokens != 15180 || len(f.ForgeCallSteps) != 4 ||
		!reflect.DeepEqual(f.ForgeCallSteps[0], ForgeCallStep{Step: 1, MS: 21000, Tool: "machine_delete_v1", Failed: true, Reasons: []string{"SW_DAEMON_NOT_INSTALLED"}}) ||
		!reflect.DeepEqual(f.ForgeCallSteps[2], ForgeCallStep{Step: 4, MS: 56000, Tool: "machine_delete_v1"}) {
		t.Fatalf("the hook's friction %+v", f)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	read := func(at time.Time, view string, n int) map[string]any {
		return map[string]any{"timestamp": at, "extra": map[string]any{"sw": map[string]any{"kind": "admitted", "operation": "op_00",
			"read": map[string]any{"view": view, "bytes": n, "cursor": "dmn_01TEST:1:1"}}}}
	}
	minute := func(m, s int) time.Time { return time.Date(2026, 11, 7, 19, m, s, 0, time.UTC) }
	grant := map[string]any{"session_id": "op_00", "agent": map[string]any{"name": "person@eval"}, "steps": []any{
		map[string]any{"timestamp": minute(54, 59), "tool_calls": []any{map[string]any{"tool_call_id": "op_00", "function_name": capabilityGrant, "arguments": map[string]any{"run": principal}}}},
		read(minute(55, 0), "registry", 7900), read(minute(55, 1), "registry", 8700),
		read(minute(55, 20), "machines", 2043),
		read(minute(57, 0), "machines", 1340),
	}}
	writeExport(t, dir, "00-op_00", grant, nil)
	exportCall(t, dir, principal, 1, "machine.delete.v1", "reconcilable_write", "succeeded", "deleted", map[string]any{"machine": "apple/scratch-9480"}, nil)
	task := Task{Oracle: Oracle{Capabilities: []string{"machine.delete.v1"}}}
	if err := DeriveFriction(f, dir, task, principal, 470); err != nil {
		t.Fatal(err)
	}
	want := ContextBeforeFirstCall{Source: contextSource, ToolDefinitions: 16600, ToolListPages: 2, Instructions: 470, Reads: 2043}
	if *f.Context != want || *f.ContextBytesBeforeFirstCall != 19113 {
		t.Errorf("context %+v, %d bytes", *f.Context, *f.ContextBytesBeforeFirstCall)
	}
	if *f.StepsToFirstRightAction != 4 || *f.TimeToFirstRightActionMS != 56000 || !*f.RightActionReached {
		t.Errorf("first right action: %d steps, %d ms, reached %v", *f.StepsToFirstRightAction, *f.TimeToFirstRightActionMS, *f.RightActionReached)
	}

	// A forge mcp call names the capability itself. A run whose calls never include one the
	// oracle expects counts every step, has no time, and did not reach it.
	f = hookFriction(t)
	f.ForgeCallSteps = []ForgeCallStep{{Step: 1, MS: 9000, Tool: "machine.stop.v1"}}
	if err := DeriveFriction(f, dir, task, principal, 0); err != nil {
		t.Fatal(err)
	}
	if *f.StepsToFirstRightAction != 9 || f.TimeToFirstRightActionMS != nil || *f.RightActionReached {
		t.Errorf("no right action: %d steps, %v ms, reached %v", *f.StepsToFirstRightAction, f.TimeToFirstRightActionMS, *f.RightActionReached)
	}
	f.ForgeCallSteps = []ForgeCallStep{{Step: 3, MS: 9000, Tool: "machine.delete.v1"}}
	if err := DeriveFriction(f, dir, task, principal, 0); err != nil || *f.StepsToFirstRightAction != 3 {
		t.Errorf("a forge mcp call of the capability: %v, %d steps", err, *f.StepsToFirstRightAction)
	}

	// A hook that reported no steps, as an older one, is left as it was.
	old := &Friction{ToolCalls: 4}
	if err := DeriveFriction(old, dir, task, principal, 470); err != nil || old.Context != nil || old.StepsToFirstRightAction != nil {
		t.Errorf("a friction without steps: %v %+v", err, old)
	}

	// The report shows each one's median.
	rows := Summarise([]Record{{Task: "a", Surface: SurfaceMCP, Mode: ModeModel, Temperature: Cold, Friction: f}})
	var out bytes.Buffer
	if err := Report(&out, rows); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"context bytes p50", "steps to right action p50", "18643", "30000 ms", "120000 ms"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report has no %q:\n%s", want, out.String())
		}
	}
}

// A task's oracle may name its right action's rule. With first_call, the first call of the
// capability is the right action, refused or not: in the fixture the delete whose answer
// was lost, at step 1, where the default waits for the successful delete at step 4. With
// report, it is the first successful conclusion note, reached only when no write was
// accepted before it: the fixture's note at 19:56:45 follows the delete accepted at
// 19:56:01, so it is not reached; a note at 19:55:35 precedes it and is.
func TestATasksRuleFindsARightActionThatFailsByDesign(t *testing.T) {
	const principal = "agent:forge-eval/test"
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ExportsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	exportCall(t, dir, principal, 1, "machine.delete.v1", "reconcilable_write", "succeeded", "deleted", map[string]any{"machine": "apple/scratch-9480"}, nil)
	oracle := func(rule *RightAction) Task {
		return Task{Oracle: Oracle{Capabilities: []string{"machine.delete.v1"}, RightAction: rule}}
	}
	for _, c := range []struct {
		name string
		rule *RightAction
		// calls replace the fixture's Forge calls when set.
		calls   []ForgeCallStep
		steps   int
		ms      *int64
		reached bool
	}{
		{"default", nil, nil, 4, ptr(int64(56000)), true},
		{"first call, refused or not", &RightAction{FirstCall: "machine.delete.v1"}, nil, 1, ptr(int64(21000)), true},
		{"report after a write", &RightAction{Report: true}, nil, 9, nil, false},
		{"report before any write", &RightAction{Report: true}, []ForgeCallStep{{Step: 2, MS: 30000, Tool: "kernel_operation_note_v1"}}, 2, ptr(int64(30000)), true},
		{"a refused note is no report", &RightAction{Report: true},
			[]ForgeCallStep{{Step: 2, MS: 30000, Tool: "kernel.operation.note.v1", Failed: true, Reasons: []string{"SW_NOTE_REVISION"}}}, 9, nil, false},
		{"a first call never made", &RightAction{FirstCall: "machine.delete.v1"}, []ForgeCallStep{{Step: 2, MS: 30000, Tool: "machine_stop_v1"}}, 9, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := hookFriction(t)
			if c.calls != nil {
				f.ForgeCallSteps = c.calls
			}
			if err := DeriveFriction(f, dir, oracle(c.rule), principal, 0); err != nil {
				t.Fatal(err)
			}
			if *f.StepsToFirstRightAction != c.steps || *f.RightActionReached != c.reached || (c.ms == nil) != (f.TimeToFirstRightActionMS == nil) ||
				c.ms != nil && *c.ms != *f.TimeToFirstRightActionMS {
				t.Errorf("%d steps, %v ms, reached %v", *f.StepsToFirstRightAction, f.TimeToFirstRightActionMS, *f.RightActionReached)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// A run whose hook saw it touch the repository or the daemon's store never scores: the
// harness voids its measures with a failed validity check that names the calls.
func TestARunThatTouchedTheRepositoryIsVoid(t *testing.T) {
	f := hookFriction(t)
	if f.RepositoryTouched || f.RepositoryTouches != nil {
		t.Fatalf("the fixture touched the repository: %+v", f)
	}
	var touched Friction
	if err := json.Unmarshal([]byte(`{"repository_touched": true, "repository_touches": ["call 3, shell: cat cli/internal/eval/tasks/x.yaml"]}`), &touched); err != nil {
		t.Fatal(err)
	}
	m := Measures{Correct: true, Quality: true, Checks: []Check{{Name: "fact", Kind: "fact", Passed: true}}}
	m.Void("the run stayed out of the repository", strings.Join(touched.RepositoryTouches, "; "))
	last := m.Checks[len(m.Checks)-1]
	if m.Correct || m.Quality || last.Passed || last.Kind != "validity" || !strings.Contains(last.Detail, "tasks/x.yaml") {
		t.Errorf("void measures %+v", m)
	}
}
