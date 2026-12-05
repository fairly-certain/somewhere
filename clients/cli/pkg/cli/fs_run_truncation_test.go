package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// The regression tests for `sw fs run -o json` answering about 1.1 KiB of a 32 KiB stdout
// around a "[truncated; 31744 bytes omitted ...]" notice while saying truncated: false
// (evals/baselines/wave3-verification-scorecard.md, finding 6). Two defects made it:
//
//   - swd retains an output over its inline budget as evidence, and the evidence View
//     answers a member over 8 KiB as a preview. sw took the preview for the member.
//   - workspace.run.v1 says stdout_truncated and stderr_truncated per step. sw decoded a
//     member named truncated, which the verb never writes, so the flag was always false.

// verbStep is one step as workspace.run.v1 writes it.
func verbStep(stdout, stderr string, stdoutCut, stderrCut bool) map[string]any {
	return map[string]any{
		"argv": []any{"sh", "-c", "produce"}, "exit_code": 0, "timed_out": false, "duration_ms": 7,
		"stdout": stdout, "stderr": stderr, "stdout_truncated": stdoutCut, "stderr_truncated": stderrCut,
		"error": nil,
	}
}

func verbRunOutput(steps ...map[string]any) map[string]any {
	list := make([]any, 0, len(steps))
	for _, step := range steps {
		list = append(list, step)
	}
	return map[string]any{
		"machine": "firecracker/int-9054", "root": "~", "ok": true, "exit_code": 0,
		"duration_ms": 7, "steps": list,
	}
}

// spilledResult is the Result swd records for an output it retained as evidence: the
// envelope and a pointer, with the output's document stored under ref.
func (v *kernelEvidenceView) spilledResult(t *testing.T, ref string, output map[string]any) map[string]any {
	t.Helper()
	v.retain(t, ref, output)
	raw, _ := json.Marshal(output)
	return map[string]any{
		"summary":         "ran",
		"artifacts":       []any{map[string]any{"ref": ref, "bytes": len(raw), "content": "sha256:" + strings.Repeat("a", 64)}},
		"output_artifact": ref,
	}
}

// runJSON runs `sw fs run -o json` against a fake whose workspace.run.v1 answers result.
func runJSON(t *testing.T, f *workspaceIntentFakeDaemon, result map[string]any, extra ...string) (fsRunOutput, string, string, error) {
	t.Helper()
	f.intentFn = func(contract.Intent) (contract.OperationState, map[string]any) {
		return contract.OperationStateSucceeded, result
	}
	args := append([]string{"run", "9054", "-o", "json"}, extra...)
	stdout, stderr, err := f.run("", append(args, "--", "sh", "-c", "produce")...)
	var out fsRunOutput
	if stdout != "" {
		if decErr := json.Unmarshal([]byte(stdout), &out); decErr != nil {
			t.Fatalf("sw fs run -o json wrote what is not JSON: %v\n%s", decErr, stdout)
		}
	}
	return out, stdout, stderr, err
}

// TestFSRunJSONAnswersASpilledOutputWhole is the regression test for the preview: whatever
// the size and shape of the output swd retained, sw answers every step's streams byte for
// byte, in JSON and as text.
func TestFSRunJSONAnswersASpilledOutputWhole(t *testing.T) {
	twelve := make([]map[string]any, 0, 12)
	for i := range 12 {
		twelve = append(twelve, verbStep(fmt.Sprintf("step %d\n%s", i, base64Lines(5<<10)), fmt.Sprintf("warn %d\n", i), false, false))
	}
	cases := []struct {
		name  string
		steps []map[string]any
	}{
		{"a 32 KiB stdout, as reported", []map[string]any{verbStep(base64Lines(32<<10), "", false, false)}},
		{"just over the inline budget", []map[string]any{verbStep(base64Lines(4097), "", false, false)}},
		{"just over the evidence budget", []map[string]any{verbStep(base64Lines(8193), "", false, false)}},
		{"both streams at the verb's 1 MiB cap", []map[string]any{verbStep(base64Lines(1<<20), base64Lines(1<<20), false, false)}},
		// More steps than the eight a preview keeps of an array.
		{"twelve steps", twelve},
		// Too short to be cut into chunks at the default budget, and over it once escaped.
		{"escapes that double a 4 KiB stdout", []map[string]any{verbStep(strings.Repeat("\x1b[0m\n", 800), "", false, false)}},
		{"4096 newlines", []map[string]any{verbStep(strings.Repeat("\n", 4096), "", false, false)}},
		{"multi-byte text across chunk edges", []map[string]any{verbStep(strings.Repeat("é日本語🙂\n", 3000), strings.Repeat("ü", 5000), false, false)}},
		// An output that quotes the kernel's notice is not a preview.
		{"an output that contains the notice", []map[string]any{verbStep(base64Lines(6<<10)+"\n... [truncated; 31744 bytes omitted — read selector /steps/0/stdout for chunked output] ...\n"+base64Lines(6<<10), "", false, false)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := startWorkspaceIntentFakeDaemon(t)
			result := f.evidence.spilledResult(t, "ev_run", verbRunOutput(tc.steps...))

			out, raw, _, err := runJSON(t, f, result)
			if err != nil {
				t.Fatalf("sw fs run -o json: %v", err)
			}
			if len(out.Steps) != len(tc.steps) {
				t.Fatalf("sw answered %d steps, the verb wrote %d", len(out.Steps), len(tc.steps))
			}
			var text strings.Builder
			for i, step := range out.Steps {
				want := tc.steps[i]
				if step.Stdout != want["stdout"] {
					t.Fatalf("step %d: stdout is %d bytes, the verb wrote %d", i, len(step.Stdout), len(want["stdout"].(string)))
				}
				if step.Stderr != want["stderr"] {
					t.Fatalf("step %d: stderr is %d bytes, the verb wrote %d", i, len(step.Stderr), len(want["stderr"].(string)))
				}
				if step.Truncated || step.StdoutTruncated || step.StderrTruncated {
					t.Fatalf("step %d: reported truncated for a whole output: %+v", i, step)
				}
				text.WriteString(step.Stdout)
			}
			if !out.OK || out.Machine != "firecracker/int-9054" || out.DurationMs != 7 {
				t.Fatalf("the rest of the output did not survive: %s", raw[:min(len(raw), 300)])
			}

			// As text, the streams are the same bytes, with no warning.
			stdout, stderr, err := f.run("", "run", "9054", "--keep-stderr", "--", "sh", "-c", "produce")
			if err != nil {
				t.Fatalf("sw fs run: %v", err)
			}
			if len(tc.steps) == 1 && stdout != text.String() {
				t.Fatalf("text stdout is %d bytes, want %d", len(stdout), text.Len())
			}
			if strings.Contains(stderr, "sw: warning") {
				t.Fatalf("a whole output was warned about: %q", stderr)
			}
		})
	}
}

// TestFSRunJSONAnswersAnInlineOutputWhole covers the output swd sent inline, over 4 KiB:
// nothing is read from evidence and nothing is cut.
func TestFSRunJSONAnswersAnInlineOutputWhole(t *testing.T) {
	for _, size := range []int{4097, 6 << 10, 100 << 10} {
		f := startWorkspaceIntentFakeDaemon(t)
		stdout, stderr := base64Lines(size), base64Lines(size/2)
		out, _, _, err := runJSON(t, f, verbRunOutput(verbStep(stdout, stderr, false, false)))
		if err != nil {
			t.Fatalf("%d bytes: sw fs run -o json: %v", size, err)
		}
		if len(out.Steps) != 1 || out.Steps[0].Stdout != stdout || out.Steps[0].Stderr != stderr || out.Steps[0].Truncated {
			t.Fatalf("%d bytes: the inline output did not come back whole and untruncated", size)
		}
		if reads := f.evidence.readCount("ev_run", ""); reads != 0 {
			t.Fatalf("%d bytes: an inline output read evidence %d times", size, reads)
		}
	}
}

// TestFSRunReportsTruncatedWhenTheVerbCutAStream is the regression test for the flag: a
// stream the verb cut is reported truncated, inline or retained, in JSON and as text.
func TestFSRunReportsTruncatedWhenTheVerbCutAStream(t *testing.T) {
	kept := base64Lines(32 << 10)
	cases := []struct {
		name                 string
		stdoutCut, stderrCut bool
		warning              string
	}{
		{"stdout", true, false, "sw: warning: step 1 wrote more stdout than was kept; raise --max-output to keep more\n"},
		{"stderr", false, true, "sw: warning: step 1 wrote more stderr than was kept; raise --max-output to keep more\n"},
		{"both", true, true, "sw: warning: step 1 wrote more stdout and stderr than was kept; raise --max-output to keep more\n"},
	}
	for _, tc := range cases {
		for _, spilled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s spilled=%v", tc.name, spilled), func(t *testing.T) {
				f := startWorkspaceIntentFakeDaemon(t)
				result := verbRunOutput(verbStep(kept, "", tc.stdoutCut, tc.stderrCut))
				if spilled {
					result = f.evidence.spilledResult(t, "ev_run", result)
				}
				out, raw, _, err := runJSON(t, f, result)
				if err != nil {
					t.Fatalf("sw fs run -o json: %v", err)
				}
				step := out.Steps[0]
				if !step.Truncated || step.StdoutTruncated != tc.stdoutCut || step.StderrTruncated != tc.stderrCut {
					t.Fatalf("a cut stream was not reported: truncated=%v stdout_truncated=%v stderr_truncated=%v", step.Truncated, step.StdoutTruncated, step.StderrTruncated)
				}
				if step.Stdout != kept {
					t.Fatalf("the kept stdout is %d bytes, the verb kept %d", len(step.Stdout), len(kept))
				}
				// The wire says so in the members a reader of the JSON looks for.
				var wire struct {
					Steps []map[string]any `json:"steps"`
				}
				if err := json.Unmarshal([]byte(raw), &wire); err != nil {
					t.Fatal(err)
				}
				if wire.Steps[0]["truncated"] != true || wire.Steps[0]["stdout_truncated"] != tc.stdoutCut || wire.Steps[0]["stderr_truncated"] != tc.stderrCut {
					t.Fatalf("the JSON does not say what was cut: %v", wire.Steps[0])
				}

				_, stderr, err := f.run("", "run", "9054", "--", "sh", "-c", "produce")
				if err != nil {
					t.Fatalf("sw fs run: %v", err)
				}
				if stderr != tc.warning {
					t.Fatalf("text mode warned %q, want %q", stderr, tc.warning)
				}
			})
		}
	}
}

// TestFSRunTruncationWarningStartsItsOwnLine covers a stderr cut in the middle of a line:
// the warning does not run on from it.
func TestFSRunTruncationWarningStartsItsOwnLine(t *testing.T) {
	for _, tc := range []struct{ stderr, want string }{
		{"cut in the middle of a li", "cut in the middle of a li\nsw: warning: step 1 wrote more stderr than was kept; raise --max-output to keep more\n"},
		{"cut at a line's end\n", "cut at a line's end\nsw: warning: step 1 wrote more stderr than was kept; raise --max-output to keep more\n"},
	} {
		f := startWorkspaceIntentFakeDaemon(t)
		f.intentFn = func(contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateSucceeded, verbRunOutput(verbStep("out\n", tc.stderr, false, true))
		}
		_, stderr, err := f.run("", "run", "9054", "--keep-stderr", "--", "sh", "-c", "produce")
		if err != nil || stderr != tc.want {
			t.Fatalf("stderr=%q err=%v, want %q", stderr, err, tc.want)
		}
	}
}

// TestFSRunMaxOutputReachesTheVerb pins the budget a caller raises to keep more.
func TestFSRunMaxOutputReachesTheVerb(t *testing.T) {
	f := startWorkspaceIntentFakeDaemon(t)
	var seen map[string]any
	f.intentFn = func(in contract.Intent) (contract.OperationState, map[string]any) {
		seen = in.Arguments
		return contract.OperationStateSucceeded, verbRunOutput(verbStep("ok\n", "", false, false))
	}
	if _, _, err := f.run("", "run", "9054", "--max-output", "1048576", "--", "true"); err != nil {
		t.Fatal(err)
	}
	if seen["max_output_bytes"] != float64(1<<20) {
		t.Fatalf("--max-output did not reach workspace.run.v1: %v", seen)
	}
	if _, _, err := f.run("", "run", "9054", "--", "true"); err != nil {
		t.Fatal(err)
	}
	if _, sent := seen["max_output_bytes"]; sent {
		t.Fatalf("an unset --max-output sent max_output_bytes: %v", seen)
	}
}

// TestFSRunFailsRatherThanAnswerAPreview pins the last resort. A daemon whose evidence
// View shortens a member and offers no way to read it whole gets an error from sw, never
// the preview with truncated: false.
func TestFSRunFailsRatherThanAnswerAPreview(t *testing.T) {
	stdout := base64Lines(32 << 10)
	t.Run("a string that is never cut into chunks", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		f.evidence.neverChunk = true
		result := f.evidence.spilledResult(t, "ev_run", verbRunOutput(verbStep(stdout, "", false, false)))
		_, raw, _, err := runJSON(t, f, result)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_EVIDENCE_TRUNCATED" {
			t.Fatalf("want SW_EVIDENCE_TRUNCATED, got %v (stdout %q)", err, raw[:min(len(raw), 200)])
		}
		if raw != "" {
			t.Fatalf("sw answered an output beside the error: %q", raw[:min(len(raw), 200)])
		}
	})
	t.Run("a chunk that is missing", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		f.evidence.dropChunk = 3
		result := f.evidence.spilledResult(t, "ev_run", verbRunOutput(verbStep(stdout, "", false, false)))
		_, raw, _, err := runJSON(t, f, result)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_EVIDENCE_TRUNCATED" || raw != "" {
			t.Fatalf("want SW_EVIDENCE_TRUNCATED and no output, got %v (stdout %q)", err, raw[:min(len(raw), 200)])
		}
	})
	t.Run("an empty document where the output is named", func(t *testing.T) {
		// The pointer names the output. An empty document there is never replaced by the
		// first thing the Result lists as evidence, here a run that says ok.
		f := startWorkspaceIntentFakeDaemon(t)
		f.evidence.retain(t, "ev_other", verbRunOutput(verbStep("from other evidence\n", "", false, false)))
		f.evidence.retain(t, "ev_empty", map[string]any{})
		result := map[string]any{
			"summary":         "ran",
			"artifacts":       []any{map[string]any{"reference": "ev_other"}, map[string]any{"reference": "ev_empty"}},
			"output_artifact": "ev_empty",
		}
		_, raw, _, err := runJSON(t, f, result)
		if err == nil || !strings.Contains(err.Error(), "ev_empty") || raw != "" {
			t.Fatalf("want the empty output named and no output, got %v (stdout %q)", err, raw)
		}
		if reads := f.evidence.readCount("ev_other", ""); reads != 0 {
			t.Fatalf("evidence the Result did not name as its output was read %d times", reads)
		}
	})
	t.Run("evidence that is gone", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		result := f.evidence.spilledResult(t, "ev_run", verbRunOutput(verbStep(stdout, "", false, false)))
		result["output_artifact"] = "ev_gone"
		_, raw, _, err := runJSON(t, f, result)
		if err == nil || !strings.Contains(err.Error(), "ev_gone") || raw != "" {
			t.Fatalf("want the unreadable evidence named and no output, got %v (stdout %q)", err, raw)
		}
	})
}

// TestFSRunExecFallbackReportsTruncated covers the machine.exec.v1 form sw uses against a
// daemon without workspace.run.v1: an output that verb cut is reported truncated.
func TestFSRunExecFallbackReportsTruncated(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execTruncated = true
	f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, "kept\n", "", nil
	}
	stdout, _, err := f.run("", "fs", "run", "9054", "-o", "json", "--", "produce")
	if err != nil {
		t.Fatal(err)
	}
	var out fsRunOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("%v: %q", err, stdout)
	}
	if len(out.Steps) != 1 || !out.Steps[0].Truncated || out.Steps[0].Stdout != "kept\n" {
		t.Fatalf("the fallback did not report a cut output: %+v", out)
	}
	_, stderr, err := f.run("", "fs", "run", "9054", "--", "produce")
	if err != nil || !strings.Contains(stderr, "sw: warning: step 1 wrote more output than was kept\n") {
		t.Fatalf("text mode did not warn: err=%v stderr=%q", err, stderr)
	}
}

// TestFSEvalJSONAnswersASpilledOutputWhole covers the same defect in sw fs eval: its
// stdout, its stderr and its result come back whole, and so does the script's error, which
// the kernel carries under `_output` because the Result envelope has an `error` of its own.
func TestFSEvalJSONAnswersASpilledOutputWhole(t *testing.T) {
	bigResult := map[string]any{"files": []any{}, "summary": strings.Repeat("s", 9000)}
	files := make([]any, 0, 40)
	for i := range 40 {
		files = append(files, map[string]any{"path": fmt.Sprintf("src/file-%02d.ts", i), "content": base64Lines(700 + i), "lines": float64(i)})
	}
	bigResult["files"] = files
	evalOutput := map[string]any{
		"machine": "firecracker/int-9054", "root": "~", "ok": false, "result": bigResult,
		"stdout": base64Lines(20 << 10), "stderr": strings.Repeat("warn\n", 2500),
		"touched": []any{}, "after_digests": []any{}, "rolled_back": true,
		"error": "ReferenceError: nope is not defined", "duration_ms": 31,
	}
	for _, spilled := range []bool{false, true} {
		t.Run(fmt.Sprintf("spilled=%v", spilled), func(t *testing.T) {
			f := startWorkspaceIntentFakeDaemon(t)
			result := map[string]any{}
			if spilled {
				result = f.evidence.spilledResult(t, "ev_eval", evalOutput)
			} else {
				// Inline, as the kernel serialises it: `error` is relocated.
				for key, value := range evalOutput {
					result[key] = value
				}
				delete(result, "error")
				result["_output"] = map[string]any{"error": evalOutput["error"]}
			}
			f.intentFn = func(contract.Intent) (contract.OperationState, map[string]any) {
				return contract.OperationStateSucceeded, result
			}
			raw, _, err := f.run("", "eval", "9054", "-o", "json", "--code", "nope()")
			var typed *clierror.Error
			if !errors.As(err, &typed) || typed.Code != "SW_FS_EVAL_FAILED" || !strings.Contains(typed.Message, "ReferenceError: nope is not defined") {
				t.Fatalf("want SW_FS_EVAL_FAILED naming the script's error, got %v", err)
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(raw), &got); err != nil {
				t.Fatalf("%v: %q", err, raw[:min(len(raw), 200)])
			}
			var want map[string]any
			wantRaw, _ := json.Marshal(evalOutput)
			_ = json.Unmarshal(wantRaw, &want)
			for _, key := range []string{"stdout", "stderr", "result", "error", "rolled_back", "duration_ms"} {
				if !reflect.DeepEqual(got[key], want[key]) {
					t.Fatalf("%s did not come back as the verb wrote it", key)
				}
			}
		})
	}
}

// TestFSReadThroughAnIntentAnswersASpilledFileWhole covers sw fs read when policy declines
// the fast path: the read is an Operation, a file over the inline budget is retained, and
// its content comes back whole.
func TestFSReadThroughAnIntentAnswersASpilledFileWhole(t *testing.T) {
	f := startWorkspaceIntentFakeDaemon(t)
	f.fastFunc = func(verb string, _ map[string]any) (int, map[string]any) {
		return http.StatusConflict, map[string]any{"error": map[string]any{
			"code": "failed", "reason": "SW_FAST_READ_DECLINED", "message": "workspace." + verb + ".v1 is not served outside an Operation for this call",
		}}
	}
	content := strings.Repeat("export const answer = 42; // é\n", 1500)
	result := f.evidence.spilledResult(t, "ev_read", map[string]any{
		"machine": "firecracker/int-9054", "root": "~",
		"items": []any{map[string]any{"path": "src/a.ts", "exists": true, "sha256": "sha256:abc", "content": content, "truncated": false}},
	})
	f.intentFn = func(in contract.Intent) (contract.OperationState, map[string]any) {
		if in.Capability != capability.WorkspaceReadV1 {
			return contract.OperationStateFailed, map[string]any{}
		}
		return contract.OperationStateSucceeded, result
	}
	raw, _, err := f.run("", "read", "9054", "src/a.ts", "-o", "json")
	if err != nil {
		t.Fatalf("sw fs read -o json: %v", err)
	}
	var rec fsReadRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Content != content || rec.Bytes != len(content) || rec.Truncated {
		t.Fatalf("the file came back as %d bytes (truncated=%v), want %d whole", len(rec.Content), rec.Truncated, len(content))
	}
}
