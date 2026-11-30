package eval

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// WorkspaceMetrics decomposes a live coding or audit run's time and context hygiene
// (evals/README.md, Tier 2 and Tier 3): where the wall clock went, how often output spilled
// out of the model's context, how often a patch landed first time and what the run cost.
// Every member is optional: a hook or live harness reports what it can see, and a scripted
// run reports none. It never decides whether a run was correct.
type WorkspaceMetrics struct {
	// The wall clock, decomposed: setting the sandbox up, executing tools, the final
	// verification, and the model's own thinking and output.
	SandboxSetupMS *int64 `json:"sandbox_setup_ms,omitempty"`
	ToolExecMS     *int64 `json:"tool_exec_ms,omitempty"`
	VerifyWallMS   *int64 `json:"verify_wall_ms,omitempty"`
	LLMThinkingMS  *int64 `json:"llm_thinking_ms,omitempty"`
	LLMOutputMS    *int64 `json:"llm_output_ms,omitempty"`
	// Context hygiene: tool results the harness spilled to disk rather than inline,
	// jq or ad hoc unpacking of a spilled result, and tool calls that errored.
	SpillToDiskCount *int `json:"spill_to_disk_count,omitempty"`
	JQUnpackCount    *int `json:"jq_unpack_count,omitempty"`
	ToolErrorCount   *int `json:"tool_error_count,omitempty"`
	// PatchAttempts are the patch calls the run made; PatchFirstTryCount those that applied
	// without an earlier failed attempt at the same edit. PatchFirstTryRate is derived.
	PatchAttempts      *int     `json:"patch_attempts,omitempty"`
	PatchFirstTryCount *int     `json:"patch_first_try_count,omitempty"`
	PatchFirstTryRate  *float64 `json:"patch_first_try_rate,omitempty"`
	// Tokens and cost as the harness reported them; never derived from bytes.
	TokensIn     *int64   `json:"tokens_in,omitempty"`
	TokensCached *int64   `json:"tokens_cached,omitempty"`
	TokensOut    *int64   `json:"tokens_out,omitempty"`
	EstimatedUSD *float64 `json:"estimated_usd,omitempty"`
}

// Derive completes what is computed from the reported members: the first-try patch rate.
func (w *WorkspaceMetrics) Derive() {
	if w == nil || w.PatchAttempts == nil || w.PatchFirstTryCount == nil || *w.PatchAttempts <= 0 {
		return
	}
	rate := float64(*w.PatchFirstTryCount) / float64(*w.PatchAttempts)
	w.PatchFirstTryRate = &rate
}

// LiveSchema names the scorecard row a Tier 2 or Tier 3 live evaluation writes, one per
// trial (evals/README.md, "Scorecards").
const LiveSchema = "forge-eval.live.v1"

// LiveRow is one trial of a live evaluation: which task ran where with which model, through
// which surface, whether its grader passed it, and what it cost. forge-eval compare reads
// these beside the metric lines forge-eval scorecard appends.
type LiveRow struct {
	Schema      string `json:"schema"`
	Suite       string `json:"suite,omitempty"`
	Task        string `json:"task"`
	Environment string `json:"environment"`
	Model       string `json:"model"`
	Surface     string `json:"surface,omitempty"`
	Round       string `json:"round,omitempty"`
	Commit      string `json:"commit,omitempty"`
	Trial       int    `json:"trial,omitempty"`
	Date        string `json:"date,omitempty"`
	Passed      bool   `json:"passed"`
	WallMS      int64  `json:"wall_ms"`
	// Items are the agent's transcript items: messages and tool calls together.
	Items       int    `json:"items,omitempty"`
	TestsPassed *int   `json:"tests_passed,omitempty"`
	TestsTotal  *int   `json:"tests_total,omitempty"`
	Findings    *int   `json:"findings,omitempty"`
	Notes       string `json:"notes,omitempty"`
	// StepMS are a Tier 0 bench's per-probe timings, by probe name.
	StepMS map[string]int64 `json:"step_ms,omitempty"`
	// Workspace decomposes the trial's time and context hygiene.
	Workspace *WorkspaceMetrics `json:"workspace,omitempty"`
}

// Validate refuses a row that cannot be compared.
func (r LiveRow) Validate() error {
	var missing []string
	for _, f := range [][2]string{{"task", r.Task}, {"environment", r.Environment}, {"model", r.Model}} {
		if strings.TrimSpace(f[1]) == "" {
			missing = append(missing, f[0])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("live row lacks %s", strings.Join(missing, ", "))
	}
	if r.WallMS < 0 {
		return errors.New("live row has a negative wall_ms")
	}
	return nil
}

// AppendLiveRows appends rows to a JSONL scorecard, creating it when absent.
func AppendLiveRows(path string, rows ...LiveRow) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- appends an eval scorecard named by the caller.
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, r := range rows {
		if r.Schema == "" {
			r.Schema = LiveSchema
		}
		r.Workspace.Derive()
		if err := r.Validate(); err != nil {
			_ = f.Close()
			return err
		}
		line, err := json.Marshal(r)
		if err != nil {
			_ = f.Close()
			return err
		}
		_, _ = w.Write(append(line, '\n'))
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ReadLiveRows reads the live rows of a JSONL stream, skipping blank lines and rows of
// another schema.
func ReadLiveRows(r io.Reader) ([]LiveRow, error) {
	var rows []LiveRow
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for n := 1; scanner.Scan(); n++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		var row LiveRow
		if err := json.Unmarshal([]byte(text), &row); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if row.Schema != LiveSchema {
			continue
		}
		rows = append(rows, row)
	}
	return rows, scanner.Err()
}
