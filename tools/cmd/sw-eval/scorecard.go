package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/fairly-certain/somewhere/tools/internal/eval"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// scorecardCommand appends a recorded run's measures to a scorecard (quality-loop.md, Q6):
// quality first, as rates over the run's records, then cost, as means per record. A
// scripted run records under eval-scripted, where every rate must stay at one: its agent is
// the task's own, so a lower rate means the tool surface broke. A model run records under
// eval-model.
//
//	forge-eval scorecard --out <scorecard.jsonl> [<run directory>]
func scorecardCommand(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("forge-eval scorecard", flag.ContinueOnError)
	out := flags.String("out", "", "The scorecard file to append to")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("name the scorecard file with --out")
	}
	dir := flags.Arg(0)
	if dir == "" {
		latest, err := latestRun(defaultState())
		if err != nil {
			return err
		}
		dir = latest
	}
	records, _, err := eval.ReadRecords(dir)
	if err != nil {
		return err
	}
	lines, err := evalLines(records)
	if err != nil {
		return err
	}
	if err := scorecard.Append(*out, lines...); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%d scorecard lines from %d records in %s\n", len(lines), len(records), dir)
	return err
}

// evalLines are the scorecard lines of records, which must all be of one mode.
func evalLines(records []eval.Record) ([]scorecard.Line, error) {
	if len(records) == 0 {
		return nil, errors.New("the run has no records")
	}
	mode := records[0].Mode
	var correct, quality, selected, wrong, duplicate, unsupported, payload, tools int
	var input, output, reported int64
	for _, r := range records {
		if r.Mode != mode {
			return nil, fmt.Errorf("the run mixes %s and %s records", mode, r.Mode)
		}
		m := r.Measures
		correct += boolCount(m.Correct)
		quality += boolCount(m.Quality)
		selected += boolCount(m.ToolSelection.Correct)
		wrong += len(m.WrongTarget)
		duplicate += len(m.DuplicateEffects)
		unsupported += len(m.Unsupported)
		payload += m.Efficiency.PayloadBytes
		tools += m.Efficiency.ToolExecutions
		if r.Tokens.Status == eval.TokensReported && r.Tokens.Input != nil && r.Tokens.Output != nil {
			input += *r.Tokens.Input
			output += *r.Tokens.Output
			reported++
		}
	}
	run := "eval-scripted"
	if mode == eval.ModeModel {
		run = "eval-model"
	}
	n := len(records)
	line := func(metric, unit, stat string, value float64) scorecard.Line {
		return scorecard.Stamp(scorecard.Line{Metric: metric, Run: run, Value: value, Unit: unit, Stat: stat, N: n})
	}
	rate := func(k int) float64 { return float64(k) / float64(n) }
	lines := []scorecard.Line{
		line("eval.correct", "ratio", "mean", rate(correct)),
		line("eval.quality", "ratio", "mean", rate(quality)),
		line("eval.tool_selection", "ratio", "mean", rate(selected)),
		line("eval.wrong_target_actions", "count", "value", float64(wrong)),
		line("eval.duplicate_effects", "count", "value", float64(duplicate)),
		line("eval.unsupported_conclusions", "count", "value", float64(unsupported)),
		line("eval.payload_bytes", "bytes", "mean", float64(payload)/float64(n)),
		line("eval.tool_executions", "count", "mean", float64(tools)/float64(n)),
	}
	if reported > 0 {
		lines = append(lines,
			line("eval.input_tokens", "tokens", "mean", float64(input)/float64(reported)),
			line("eval.output_tokens", "tokens", "mean", float64(output)/float64(reported)))
	}
	lines = append(lines, frictionLines(records, run)...)
	return append(lines, workspaceLines(records, run)...), nil
}

// workspaceLines are the means of the time decomposition and context hygiene a live hook
// reported (eval.WorkspaceMetrics), each over the records that carry it: none for a
// scripted run.
func workspaceLines(records []eval.Record, run string) []scorecard.Line {
	var lines []scorecard.Line
	for _, m := range []struct {
		metric, unit string
		value        func(*eval.WorkspaceMetrics) *float64
	}{
		{"eval.workspace.sandbox_setup_ms", "ms", func(w *eval.WorkspaceMetrics) *float64 { return number(w.SandboxSetupMS) }},
		{"eval.workspace.tool_exec_ms", "ms", func(w *eval.WorkspaceMetrics) *float64 { return number(w.ToolExecMS) }},
		{"eval.workspace.verify_wall_ms", "ms", func(w *eval.WorkspaceMetrics) *float64 { return number(w.VerifyWallMS) }},
		{"eval.workspace.llm_thinking_ms", "ms", func(w *eval.WorkspaceMetrics) *float64 { return number(w.LLMThinkingMS) }},
		{"eval.workspace.llm_output_ms", "ms", func(w *eval.WorkspaceMetrics) *float64 { return number(w.LLMOutputMS) }},
		{"eval.workspace.spill_to_disk", "count", func(w *eval.WorkspaceMetrics) *float64 { return number(w.SpillToDiskCount) }},
		{"eval.workspace.jq_unpacks", "count", func(w *eval.WorkspaceMetrics) *float64 { return number(w.JQUnpackCount) }},
		{"eval.workspace.tool_errors", "count", func(w *eval.WorkspaceMetrics) *float64 { return number(w.ToolErrorCount) }},
		{"eval.workspace.patch_attempts", "count", func(w *eval.WorkspaceMetrics) *float64 { return number(w.PatchAttempts) }},
		{"eval.workspace.patch_first_try_rate", "ratio", func(w *eval.WorkspaceMetrics) *float64 { return w.PatchFirstTryRate }},
		{"eval.workspace.estimated_usd", "usd", func(w *eval.WorkspaceMetrics) *float64 { return w.EstimatedUSD }},
	} {
		var total float64
		var k int
		for _, r := range records {
			if r.Workspace == nil {
				continue
			}
			if v := m.value(r.Workspace); v != nil {
				total += *v
				k++
			}
		}
		if k > 0 {
			lines = append(lines, scorecard.Stamp(scorecard.Line{Metric: m.metric, Run: run, Value: total / float64(k), Unit: m.unit, Stat: "mean", N: k}))
		}
	}
	return lines
}

// frictionLines are the means of the friction the model harness reported, over the records
// that carry it, and the rate of runs that gave up: none for a scripted run.
func frictionLines(records []eval.Record, run string) []scorecard.Line {
	var n, calls, failed, before, refusals, unknown, retries, gaveUp int
	for _, r := range records {
		f := r.Friction
		if f == nil {
			continue
		}
		n++
		calls += f.ToolCalls
		failed += f.FailedToolCalls
		before += f.BeforeFirstForgeCall
		refusals += f.RefusalCount()
		unknown += f.UnknownAttempts
		retries += f.Retries
		gaveUp += boolCount(f.GaveUp)
	}
	if n == 0 {
		return nil
	}
	mean := func(metric string, total int) scorecard.Line {
		return scorecard.Stamp(scorecard.Line{Metric: metric, Run: run, Value: float64(total) / float64(n), Unit: "count", Stat: "mean", N: n})
	}
	lines := []scorecard.Line{
		mean("eval.friction.tool_calls", calls),
		mean("eval.friction.failed_tool_calls", failed),
		mean("eval.friction.before_first_forge_call", before),
		mean("eval.friction.refusals", refusals),
		mean("eval.friction.unknown_attempts", unknown),
		mean("eval.friction.retries", retries),
		scorecard.Stamp(scorecard.Line{Metric: "eval.friction.gave_up", Run: run, Value: float64(gaveUp) / float64(n), Unit: "ratio", Stat: "mean", N: n}),
	}
	// The measures a run reports only with a hook that counts steps, each a mean over the
	// records that carry it.
	for _, m := range []struct {
		metric, unit string
		value        func(*eval.Friction) *float64
	}{
		{"eval.friction.context_bytes_before_first_call", "bytes", func(f *eval.Friction) *float64 { return number(f.ContextBytesBeforeFirstCall) }},
		{"eval.friction.steps_to_first_right_action", "count", func(f *eval.Friction) *float64 { return number(f.StepsToFirstRightAction) }},
		{"eval.friction.time_to_first_forge_call_ms", "ms", func(f *eval.Friction) *float64 { return number(f.TimeToFirstForgeCallMS) }},
		{"eval.friction.time_to_first_right_action_ms", "ms", func(f *eval.Friction) *float64 { return number(f.TimeToFirstRightActionMS) }},
		{"eval.friction.wall_ms", "ms", func(f *eval.Friction) *float64 { return number(f.WallMS) }},
	} {
		var total float64
		var k int
		for _, r := range records {
			if r.Friction == nil {
				continue
			}
			if v := m.value(r.Friction); v != nil {
				total += *v
				k++
			}
		}
		if k > 0 {
			lines = append(lines, scorecard.Stamp(scorecard.Line{Metric: m.metric, Run: run, Value: total / float64(k), Unit: m.unit, Stat: "mean", N: k}))
		}
	}
	return lines
}

// number is the value v points at as a float, nil when a run did not report it.
func number[T int | int64](v *T) *float64 {
	if v == nil {
		return nil
	}
	f := float64(*v)
	return &f
}

func boolCount(b bool) int {
	if b {
		return 1
	}
	return 0
}
