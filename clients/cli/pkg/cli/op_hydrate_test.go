package cli

import (
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

func (f *twelveVerbFakeDaemon) evidenceReadCount(ref string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.evidenceReads[ref]
}

// spilledModuleUpgrade arms the fake with a kernel.module.upgrade.v1 Result whose output
// swd retained as evidence, in the shape result names, and returns the output it spilled.
func spilledModuleUpgrade(t *testing.T, f *twelveVerbFakeDaemon, result map[string]any) map[string]any {
	t.Helper()
	f.registerStrictSchema(t, capability.KernelModuleUpgradeV1, "effectful", map[string]any{
		"type":       "object",
		"properties": map[string]any{"bundle": map[string]any{"type": "string"}, "action": map[string]any{"type": "string"}},
	})
	output := map[string]any{
		"bundle":        "acme-pack",
		"action":        "upgrade",
		"to_generation": "gen_02",
		"version":       "1.4.0",
		"trust":         "verified",
		"class":         "effectful",
		"auto_promoted": true,
		// Padding past swd's 4 KiB inline budget, as the output that spills carries.
		"notes": strings.Repeat("n", 6000),
	}
	f.opResult = result
	f.evidenceObjects["ev_output"] = output
	f.evidenceObjects["ev_flight"] = map[string]any{"kind": "flight_recorder", "bundle": "wrong-flight"}
	f.evidenceObjects["ev_diag"] = map[string]any{
		"state": "succeeded", "summary": "diag", "output": map[string]any{"bundle": "wrong-diag"},
	}
	return output
}

// TestRawResultReadersReceiveHydratedSpilledOutput is the regression test for the readers
// that decode op.Result themselves: with the output spilled, by an output_artifact pointer
// or into the artifacts list alone, they read the verb's members as though they were
// inline, whether the Operation settles on the follow or is already terminal at the submit.
func TestRawResultReadersReceiveHydratedSpilledOutput(t *testing.T) {
	shapes := map[string]map[string]any{
		"output_artifact": {
			"summary":         "upgraded acme-pack",
			"artifacts":       []any{map[string]any{"reference": "ev_output"}},
			"output_artifact": "ev_output",
		},
		"artifacts": {
			"artifacts": []any{
				map[string]any{"reference": "ev_output"},
				map[string]any{"reference": "ev_flight"},
				map[string]any{"reference": "ev_diag"},
			},
			"diagnostic_artifact": "ev_diag",
		},
	}
	for shape, result := range shapes {
		for _, terminalOnSubmit := range []bool{false, true} {
			name := shape + "/follow"
			if terminalOnSubmit {
				name = shape + "/terminal-at-submit"
			}
			t.Run(name, func(t *testing.T) {
				f := startTwelveVerbFakeDaemon(t)
				f.returnTerminalOnSubmit = terminalOnSubmit
				spilledModuleUpgrade(t, f, result)
				access := newDaemonAccess(f.socket, f.intentsDir, io.Discard)

				got, err := invokeModuleUpgrade(t.Context(), access, map[string]any{"bundle": "acme-pack", "action": "upgrade"})
				if err != nil {
					t.Fatalf("invokeModuleUpgrade: %v", err)
				}
				if got.Bundle != "acme-pack" || got.Action != "upgrade" || got.ToGeneration != "gen_02" ||
					got.Version != "1.4.0" || got.Trust != "verified" || !got.AutoPromoted {
					t.Fatalf("the reader did not see the spilled output: %+v", got)
				}
				if reads := f.evidenceReadCount("ev_output"); reads != 1 {
					t.Fatalf("the output document was read %d times, want once", reads)
				}
				if reads := f.evidenceReadCount("ev_diag"); reads != 0 {
					t.Fatalf("the diagnostic document was read %d times as though it were the output", reads)
				}
			})
		}
	}
}

func TestFollowHydratesSpilledOutputAndKeepsTheEnvelope(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	artifacts := []any{map[string]any{"reference": "ev_output"}}
	f.opResult = map[string]any{"summary": "listed", "artifacts": artifacts, "output_artifact": "ev_output"}
	f.evidenceObjects["ev_output"] = map[string]any{
		"items": []any{"a", "b"},
		// Output members named like the envelope's own: the kernel carries them under
		// `_output` inline, and a hydrated Result must too.
		"artifacts": []any{map[string]any{"path": "dist/out.txt"}},
		"error":     "a verb's own member, not the Operation's failure",
	}
	client := newDaemonClient(f.socket)

	op, err := client.follow(t.Context(), "op_01J0000000000000000000FOLLOW", f.authority, nil)
	if err != nil {
		t.Fatalf("follow: %v", err)
	}
	want := map[string]any{
		"summary":   "listed",
		"artifacts": artifacts,
		"items":     []any{"a", "b"},
		"_output": map[string]any{
			"artifacts": []any{map[string]any{"path": "dist/out.txt"}},
			"error":     "a verb's own member, not the Operation's failure",
		},
	}
	if op.Result == nil || !reflect.DeepEqual(*op.Result, want) {
		t.Fatalf("hydrated Result\n got: %v\nwant: %v", op.Result, want)
	}

	// A hydrated Result names no pointer, so asking again reads nothing.
	again, err := client.hydrateOperation(t.Context(), op)
	if err != nil || !reflect.DeepEqual(*again.Result, want) {
		t.Fatalf("second hydration changed the Result: %v, %v", again.Result, err)
	}
	if reads := f.evidenceReadCount("ev_output"); reads != 1 {
		t.Fatalf("the output document was read %d times, want once", reads)
	}

	// The commands that render the Operation record keep the journal's own Result.
	raw, err := client.withRawResults().follow(t.Context(), "op_01J0000000000000000000FOLLOW", f.authority, nil)
	if err != nil {
		t.Fatalf("raw follow: %v", err)
	}
	if ref, _ := (*raw.Result)["output_artifact"].(string); ref != "ev_output" || len(*raw.Result) != 3 {
		t.Fatalf("a raw-results client rewrote the Result: %v", *raw.Result)
	}
	if reads := f.evidenceReadCount("ev_output"); reads != 1 {
		t.Fatalf("a raw-results client read the evidence: %d reads", reads)
	}
}

func TestFollowLeavesAnInlineResultUnread(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.evidenceObjects["ev_kept"] = map[string]any{"ok": false, "bundle": "wrong"}
	for name, result := range map[string]map[string]any{
		"inline output":             {"ok": true},
		"output beside evidence":    {"ok": true, "artifacts": []any{map[string]any{"reference": "ev_kept"}}},
		"a summary beside evidence": {"summary": "done", "artifacts": []any{map[string]any{"reference": "ev_kept"}}},
	} {
		f.opResult = result
		op, err := newDaemonClient(f.socket).follow(t.Context(), "op_01J0000000000000000000INLINE", f.authority, nil)
		if err != nil {
			t.Fatalf("%s: follow: %v", name, err)
		}
		if !reflect.DeepEqual(*op.Result, result) {
			t.Fatalf("%s: the Result changed: %v", name, *op.Result)
		}
	}
	if reads := f.evidenceReadCount("ev_kept"); reads != 0 {
		t.Fatalf("a Result that carries its output cost %d evidence reads", reads)
	}
}

func TestUnreadableSpilledOutputSettlesAndFailsClosedForStrictReaders(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	spilled := map[string]any{"output_artifact": "ev_gone", "artifacts": []any{map[string]any{"reference": "ev_gone"}}}
	f.opResult = spilled
	client := newDaemonClient(f.socket)

	// The follow still settles: the Operation ended, and its record says where the output is.
	op, err := client.follow(t.Context(), "op_01J00000000000000000000GONE", f.authority, nil)
	if err != nil {
		t.Fatalf("follow: %v", err)
	}
	if !reflect.DeepEqual(*op.Result, spilled) {
		t.Fatalf("an unreadable output rewrote the Result: %v", *op.Result)
	}
	// A reader that needs the output asks again, and is told why it has none.
	op.Capability = capability.SecretsRunV1
	kept, err := client.hydrateOperation(t.Context(), op)
	if err == nil || !strings.Contains(err.Error(), "read output of "+capability.SecretsRunV1) {
		t.Fatalf("hydrateOperation error = %v, want one naming the capability", err)
	}
	if !reflect.DeepEqual(*kept.Result, spilled) {
		t.Fatalf("a failed hydration rewrote the Result: %v", *kept.Result)
	}
}

func TestSettledHydratesAFailedOperationOnlyThroughItsPointer(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.evidenceObjects["ev_output"] = map[string]any{"status": float64(7), "stderr": "boom"}
	client := newDaemonClient(f.socket)
	failure := map[string]any{"code": "failed", "message": "exited with status 7"}

	pointed := map[string]any{"error": failure, "output_artifact": "ev_output", "artifacts": []any{map[string]any{"reference": "ev_output"}}}
	got := client.settled(t.Context(), contract.Operation{ID: "op_1", State: contract.OperationStateFailed, Result: &pointed})
	if (*got.Result)["stderr"] != "boom" || !reflect.DeepEqual((*got.Result)["error"], failure) {
		t.Fatalf("a failed Operation's pointed output was not hydrated beside its error: %v", *got.Result)
	}

	// Without a pointer, a failed Operation's artifacts are its diagnostics, not its output.
	pointerless := map[string]any{"artifacts": []any{map[string]any{"reference": "ev_output"}}}
	got = client.settled(t.Context(), contract.Operation{ID: "op_2", State: contract.OperationStateFailed, Result: &pointerless})
	if !reflect.DeepEqual(*got.Result, pointerless) {
		t.Fatalf("a failed Operation's artifact was read as its output: %v", *got.Result)
	}
	running := map[string]any{"output_artifact": "ev_output"}
	got = client.settled(t.Context(), contract.Operation{ID: "op_3", State: contract.OperationStateRunning, Result: &running})
	if !reflect.DeepEqual(*got.Result, running) {
		t.Fatalf("an Operation that has not ended was hydrated: %v", *got.Result)
	}
	if reads := f.evidenceReadCount("ev_output"); reads != 1 {
		t.Fatalf("evidence reads = %d, want 1", reads)
	}
}

func TestHydrateOperationReadsARequiredMemberFromTheRetainedDocument(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.evidenceObjects["ev_whole"] = map[string]any{
		"decision": "remote", "instance": "boat", "exit_status": float64(0),
		"output_artifacts": []any{map[string]any{"path": "dist/out.txt", "sha256": strings.Repeat("a", 64)}},
	}
	f.evidenceObjects["ev_flight"] = map[string]any{"flight_recorder": map[string]any{"decision": "wrong"}}
	artifacts := []any{map[string]any{"reference": "ev_whole"}, map[string]any{"reference": "ev_flight"}}
	brief := map[string]any{"instance": "boat", "artifacts": artifacts}
	client := newDaemonClient(f.socket)
	op := contract.Operation{ID: "op_run", Capability: capability.OffloadRunV1, State: contract.OperationStateSucceeded, Result: &brief}

	// A brief Result is not pointer-only, so nothing asks for its document unprompted.
	if got := client.settled(t.Context(), op); !reflect.DeepEqual(*got.Result, brief) {
		t.Fatalf("settled read a brief Result's document: %v", *got.Result)
	}
	if reads := f.evidenceReadCount("ev_whole"); reads != 0 {
		t.Fatalf("settled cost %d evidence reads on a brief Result", reads)
	}

	got, err := client.hydrateOperation(t.Context(), op, "decision")
	if err != nil {
		t.Fatalf("hydrateOperation: %v", err)
	}
	var out offloadRunResult
	raw, err := json.Marshal(*got.Result)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Decision != "remote" || out.Instance != "boat" {
		t.Fatalf("the retained run output was not read back: %+v", out)
	}
	if !reflect.DeepEqual((*got.Result)["artifacts"], artifacts) {
		t.Fatalf("the kernel's evidence refs were lost: %v", (*got.Result)["artifacts"])
	}
	if _, reported := extractReportedWorkloadArtifacts(*got.Result); !reported {
		t.Fatalf("the run's reported artifacts were lost: %v", *got.Result)
	}

	// With the member present nothing is read.
	if _, err := client.hydrateOperation(t.Context(), got, "decision"); err != nil {
		t.Fatal(err)
	}
	if reads := f.evidenceReadCount("ev_whole"); reads != 1 {
		t.Fatalf("the retained document was read %d times, want once", reads)
	}
}

func TestOperationFollowRendersTheJournalRecordUnhydrated(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.opResult = map[string]any{"output_artifact": "ev_output", "artifacts": []any{map[string]any{"reference": "ev_output"}}}
	f.evidenceObjects["ev_output"] = map[string]any{"notes": strings.Repeat("n", 6000)}

	stdout, _, err := f.run(nil, "operation", "follow", "op_01J0000000000000000000RECORD", "-o", "json")
	if err != nil {
		t.Fatalf("sw operation follow: %v", err)
	}
	var op contract.Operation
	if err := json.Unmarshal([]byte(stdout), &op); err != nil {
		t.Fatalf("decode %q: %v", stdout, err)
	}
	if op.Result == nil || (*op.Result)["output_artifact"] != "ev_output" {
		t.Fatalf("the record lost its evidence pointer: %s", stdout)
	}
	if _, inline := (*op.Result)["notes"]; inline || f.evidenceReadCount("ev_output") != 0 {
		t.Fatalf("sw operation follow printed the spilled document: reads=%d", f.evidenceReadCount("ev_output"))
	}
}

func TestOperationRecordCommandsFollowWithRawResults(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	access, err := openOperationRecords(cmd, daemonPaths{socket: f.socket, intents: f.intentsDir})
	if err != nil {
		t.Fatalf("openOperationRecords: %v", err)
	}
	if !access.client.rawResults {
		t.Fatal("an Operation record command's follows would hydrate the record they render")
	}
	plain, err := daemonPaths{socket: f.socket, intents: f.intentsDir}.open(cmd)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if plain.client.rawResults {
		t.Fatal("every other command's follows must hydrate a spilled output")
	}
}
