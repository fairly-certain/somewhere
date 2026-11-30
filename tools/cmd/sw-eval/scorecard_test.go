package main

import (
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

func TestEvalLinesRateQualityAndAverageCost(t *testing.T) {
	t.Parallel()
	input, output := int64(100), int64(20)
	records := []eval.Record{
		{Mode: eval.ModeModel, Measures: eval.Measures{Correct: true, Quality: true, ToolSelection: eval.Selection{Correct: true}, Efficiency: eval.Efficiency{PayloadBytes: 1000, ToolExecutions: 4}},
			Tokens: eval.Tokens{Status: eval.TokensReported, Input: &input, Output: &output}},
		{Mode: eval.ModeModel, Measures: eval.Measures{Correct: false, WrongTarget: []string{"apple/other"}, DuplicateEffects: []string{"op_1"}, Efficiency: eval.Efficiency{PayloadBytes: 3000, ToolExecutions: 6}},
			Tokens: eval.Tokens{Status: eval.TokensUnavailable}},
	}
	lines, err := evalLines(records)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, l := range lines {
		if l.Run != "eval-model" || l.N != 2 {
			t.Fatalf("%+v", l)
		}
		got[l.Metric] = l.Value
	}
	want := map[string]float64{
		"eval.correct": 0.5, "eval.quality": 0.5, "eval.tool_selection": 0.5, "eval.wrong_target_actions": 1,
		"eval.duplicate_effects": 1, "eval.unsupported_conclusions": 0, "eval.payload_bytes": 2000, "eval.tool_executions": 5,
		"eval.input_tokens": 100, "eval.output_tokens": 20,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	for metric := range got {
		if strings.HasPrefix(metric, "eval.friction.") {
			t.Errorf("%s without friction in any record", metric)
		}
	}

	// Friction is averaged over the records whose harness reported it.
	records[0].Friction = &eval.Friction{ToolCalls: 20, FailedToolCalls: 4, BeforeFirstForgeCall: 12, Retries: 1,
		Refusals: map[string]int{"SW_DAEMON_NOT_INSTALLED": 1, "SW_MCP_ERROR": 2}}
	lines, err = evalLines(records)
	if err != nil {
		t.Fatal(err)
	}
	got = map[string]float64{}
	for _, l := range lines {
		got[l.Metric] = l.Value
		if strings.HasPrefix(l.Metric, "eval.friction.") && l.N != 1 {
			t.Errorf("%s over %d records", l.Metric, l.N)
		}
	}
	for k, v := range map[string]float64{
		"eval.friction.tool_calls": 20, "eval.friction.failed_tool_calls": 4, "eval.friction.before_first_forge_call": 12,
		"eval.friction.refusals": 3, "eval.friction.unknown_attempts": 0, "eval.friction.retries": 1, "eval.friction.gave_up": 0,
	} {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %v (%v), want %v", k, g, ok, v)
		}
	}
	for metric := range got {
		if strings.Contains(metric, "right_action") || strings.HasSuffix(metric, "_ms") || strings.Contains(metric, "context") {
			t.Errorf("%s from a friction without steps", metric)
		}
	}

	// The context, steps and times are averaged over the records that report each, so a
	// run that never reached the right action adds to the steps and not to the time.
	contextBytes, steps, wall, toForge, toRight := 60000, 3, int64(40000), int64(9000), int64(12000)
	records[0].Friction.ContextBytesBeforeFirstCall, records[0].Friction.StepsToFirstRightAction = &contextBytes, &steps
	records[0].Friction.WallMS, records[0].Friction.TimeToFirstForgeCallMS, records[0].Friction.TimeToFirstRightActionMS = &wall, &toForge, &toRight
	contextBytes2, steps2, wall2 := 20000, 9, int64(80000)
	records[1].Friction = &eval.Friction{ContextBytesBeforeFirstCall: &contextBytes2, StepsToFirstRightAction: &steps2, WallMS: &wall2, GaveUp: true}
	lines, err = evalLines(records)
	if err != nil {
		t.Fatal(err)
	}
	type mean struct {
		value float64
		n     int
		unit  string
	}
	means := map[string]mean{}
	for _, l := range lines {
		means[l.Metric] = mean{l.Value, l.N, l.Unit}
	}
	for k, v := range map[string]mean{
		"eval.friction.context_bytes_before_first_call": {40000, 2, "bytes"},
		"eval.friction.steps_to_first_right_action":     {6, 2, "count"},
		"eval.friction.wall_ms":                         {60000, 2, "ms"},
		"eval.friction.time_to_first_forge_call_ms":     {9000, 1, "ms"},
		"eval.friction.time_to_first_right_action_ms":   {12000, 1, "ms"},
	} {
		if means[k] != v {
			t.Errorf("%s = %+v, want %+v", k, means[k], v)
		}
	}
	if _, err := evalLines(append(records, eval.Record{Mode: eval.ModeScripted})); err == nil {
		t.Error("a run mixing modes was accepted")
	}
	if _, err := evalLines(nil); err == nil {
		t.Error("an empty run was accepted")
	}
}

// The workspace metrics a live hook reported are averaged over the records that carry them,
// and a run without them writes no such line.
func TestEvalLinesAverageWorkspaceMetrics(t *testing.T) {
	t.Parallel()
	exec, spills, attempts, first := int64(1000), 2, 4, 3
	usd := 1.25
	w := &eval.WorkspaceMetrics{ToolExecMS: &exec, SpillToDiskCount: &spills, PatchAttempts: &attempts, PatchFirstTryCount: &first, EstimatedUSD: &usd}
	w.Derive()
	records := []eval.Record{{Mode: eval.ModeModel, Workspace: w}, {Mode: eval.ModeModel}}
	lines, err := evalLines(records)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, l := range lines {
		if strings.HasPrefix(l.Metric, "eval.workspace.") {
			if l.N != 1 {
				t.Errorf("%s over %d records", l.Metric, l.N)
			}
			got[l.Metric] = l.Value
		}
	}
	want := map[string]float64{"eval.workspace.tool_exec_ms": 1000, "eval.workspace.spill_to_disk": 2, "eval.workspace.patch_attempts": 4,
		"eval.workspace.patch_first_try_rate": 0.75, "eval.workspace.estimated_usd": 1.25}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
}
