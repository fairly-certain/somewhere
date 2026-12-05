package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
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
// that decode op.Result themselves: with the output retained behind an output_artifact
// pointer they read the verb's members as though they were inline, whether the Operation
// settles on the follow or is already terminal at the submit.
func TestRawResultReadersReceiveHydratedSpilledOutput(t *testing.T) {
	for _, terminalOnSubmit := range []bool{false, true} {
		name := "follow"
		if terminalOnSubmit {
			name = "terminal-at-submit"
		}
		t.Run(name, func(t *testing.T) {
			f := startTwelveVerbFakeDaemon(t)
			f.returnTerminalOnSubmit = terminalOnSubmit
			spilledModuleUpgrade(t, f, map[string]any{
				"summary":         "upgraded acme-pack",
				"artifacts":       []any{map[string]any{"reference": "ev_output"}},
				"output_artifact": "ev_output",
			})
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
		})
	}
}

// TestSettledNeverGraftsUnnamedEvidenceIntoAResult pins what the boundary step does not
// do. A succeeded Operation whose Result lists evidence but names no output_artifact may
// have retained a provider receipt or anything else, and a command that never asked for
// its output must not have that document's members appear in its Result.
func TestSettledNeverGraftsUnnamedEvidenceIntoAResult(t *testing.T) {
	for _, terminalOnSubmit := range []bool{false, true} {
		f := startTwelveVerbFakeDaemon(t)
		f.returnTerminalOnSubmit = terminalOnSubmit
		spilledModuleUpgrade(t, f, map[string]any{
			"artifacts": []any{map[string]any{"reference": "ev_receipt"}, map[string]any{"reference": "ev_other"}},
		})
		f.evidenceObjects["ev_receipt"] = map[string]any{"provider": "boat", "native": map[string]any{"bundle": "from-a-receipt"}, "disposition": "applied", "observation": nil}
		f.evidenceObjects["ev_other"] = map[string]any{"bundle": "from-unrelated-evidence", "version": "9.9.9"}
		access := newDaemonAccess(f.socket, f.intentsDir, io.Discard)

		got, err := invokeModuleUpgrade(t.Context(), access, map[string]any{"bundle": "acme-pack", "action": "upgrade"})
		if err != nil {
			t.Fatalf("invokeModuleUpgrade: %v", err)
		}
		if got.Bundle != "" || got.Version != "" {
			t.Fatalf("terminalOnSubmit=%v: evidence the Result never named as its output was read into it: %+v", terminalOnSubmit, got)
		}
		for _, ref := range []string{"ev_receipt", "ev_other"} {
			if reads := f.evidenceReadCount(ref); reads != 0 {
				t.Fatalf("terminalOnSubmit=%v: %s was read %d times by a command that never asked", terminalOnSubmit, ref, reads)
			}
		}
	}
}

// TestSecretsReadTheKeptDocumentOfAPointerlessResult is the regression test for the
// other spilled form: a Result that carries nothing but its evidence list. The secrets
// commands ask for it, and read the document the kernel keeps first in that list, not
// the receipt, the flight recorder or the diagnostic copy listed after it.
func TestSecretsReadTheKeptDocumentOfAPointerlessResult(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.registerStrictSchema(t, capability.SecretsRunV1, "effectful", map[string]any{
		"type": "object",
		"properties": map[string]any{
			"argv": map[string]any{"type": "array"}, "secrets": map[string]any{"type": "object"},
			"cwd": map[string]any{"type": "string"}, "timeout_seconds": map[string]any{"type": "integer"},
			"context": map[string]any{"type": "string"},
		},
	})
	largeStdout := strings.Repeat("x\n", 20000)
	f.opResult = map[string]any{
		"artifacts": []any{
			map[string]any{"reference": "ev_whole"},
			map[string]any{"reference": "ev_receipt"},
			map[string]any{"reference": "ev_flight"},
			map[string]any{"reference": "ev_diag"},
		},
		"diagnostic_artifact": "ev_diag",
	}
	f.evidenceObjects["ev_whole"] = map[string]any{
		"ok": true, "exit_code": 0, "stdout": largeStdout, "stderr": "", "bindings_used": []any{"repro-secret"},
	}
	f.evidenceObjects["ev_receipt"] = map[string]any{"provider": "host", "native": map[string]any{"ok": false, "stdout": "from a receipt"}, "disposition": "applied", "observation": nil}
	f.evidenceObjects["ev_flight"] = map[string]any{"kind": "flight_recorder", "stdout": "from the flight recorder"}
	f.evidenceObjects["ev_diag"] = map[string]any{
		"state": "succeeded", "summary": "", "error": nil, "artifacts": []any{},
		"output": map[string]any{"stdout": "from the diagnostic copy"},
	}

	stdout, _, err := f.run(&recordingRunner{}, "secrets", "run", "-o", "json", "--secret", "FOO=repro-secret", "--", "true")
	if err != nil {
		t.Fatalf("sw secrets run: %v", err)
	}
	var got secretRunResult
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("decode %q: %v", stdout, err)
	}
	if !got.OK || len(got.Stdout) != len(largeStdout) || strings.Join(got.BindingsUsed, ",") != "repro-secret" {
		t.Fatalf("the kept document was not read back: ok=%v stdout_len=%d bindings=%v", got.OK, len(got.Stdout), got.BindingsUsed)
	}
	if f.evidenceReadCount("ev_whole") != 1 || f.evidenceReadCount("ev_diag") != 0 {
		t.Fatalf("reads: whole=%d diagnostic=%d, want 1 and 0", f.evidenceReadCount("ev_whole"), f.evidenceReadCount("ev_diag"))
	}

	// With the kept document gone, nothing listed after it stands in for the output, and
	// the command says it could not read it.
	delete(f.evidenceObjects, "ev_whole")
	if _, _, err := f.run(&recordingRunner{}, "secrets", "run", "-o", "json", "--secret", "FOO=repro-secret", "--", "true"); err == nil ||
		!strings.Contains(err.Error(), "read output of "+capability.SecretsRunV1) {
		t.Fatalf("an unreadable kept document: err = %v, want a read-output failure", err)
	}
}

// TestTypedReadersReadAnOutputMemberNamedLikeTheEnvelope pins the verb's view of a
// Result. artifacts.status.v1 answers a member named `artifacts`, which the kernel
// carries under `_output` because the envelope has one too. The reader decodes the pins
// from the verb's member, inline and spilled alike, never from the kernel's evidence refs.
func TestTypedReadersReadAnOutputMemberNamedLikeTheEnvelope(t *testing.T) {
	pins := []any{
		map[string]any{"name": "jdk-21", "arch": "amd64", "sha256": strings.Repeat("a", 64), "state": "present", "bytes": float64(200)},
		map[string]any{"name": "node-22", "arch": "amd64", "sha256": strings.Repeat("b", 64), "state": "missing", "bytes": float64(0)},
	}
	for name, result := range map[string]map[string]any{
		"inline": {
			"root": "/store", "bytes": float64(200),
			"_output": map[string]any{"artifacts": pins},
		},
		"spilled": {
			"artifacts":       []any{map[string]any{"reference": "ev_status", "bytes": float64(4500)}},
			"output_artifact": "ev_status",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := startTwelveVerbFakeDaemon(t)
			f.registerStrictSchema(t, capability.ArtifactsStatusV1, "repeatable_read", map[string]any{
				"type":       "object",
				"properties": map[string]any{"verify": map[string]any{"type": "boolean"}, "all_architectures": map[string]any{"type": "boolean"}},
			})
			f.opResult = result
			f.evidenceObjects["ev_status"] = map[string]any{"root": "/store", "bytes": float64(200), "artifacts": pins}

			var stdout bytes.Buffer
			command := newHostArtifacts(&globalOptions{format: output.JSON}, daemonPaths{socket: f.socket, intents: f.intentsDir})
			command.SilenceUsage, command.SilenceErrors = true, true
			command.SetOut(&stdout)
			command.SetArgs([]string{"status"})
			if err := command.Execute(); err != nil {
				t.Fatalf("sw host artifacts status: %v", err)
			}
			var status artifactStatus
			if err := json.Unmarshal(stdout.Bytes(), &status); err != nil {
				t.Fatalf("decode %q: %v", stdout.String(), err)
			}
			if status.Root != "/store" || len(status.Artifacts) != 2 ||
				status.Artifacts[0].Name != "jdk-21" || status.Artifacts[0].State != "present" ||
				status.Artifacts[1].Name != "node-22" || status.Artifacts[1].SHA256 != strings.Repeat("b", 64) {
				t.Fatalf("the pins were not read from the verb's own member: %+v", status)
			}
		})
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

	// Without a pointer nothing says which artifact is the output, whatever the state.
	pointerless := map[string]any{"artifacts": []any{map[string]any{"reference": "ev_output"}}}
	for _, state := range []contract.OperationState{contract.OperationStateFailed, contract.OperationStateSucceeded} {
		got = client.settled(t.Context(), contract.Operation{ID: "op_2", State: state, Result: &pointerless})
		if !reflect.DeepEqual(*got.Result, pointerless) {
			t.Fatalf("a %s Operation's unnamed artifact was read as its output: %v", state, *got.Result)
		}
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
	// Retained after the kept document, and so listed after it: a provider receipt, and a
	// document that does not carry the member the reader is missing.
	f.evidenceObjects["ev_receipt"] = map[string]any{"provider": "boat", "native": map[string]any{"decision": "wrong"}, "disposition": "applied", "observation": nil}
	f.evidenceObjects["ev_other"] = map[string]any{"instance": "wrong"}
	artifacts := []any{
		map[string]any{"reference": "ev_whole"}, map[string]any{"reference": "ev_other"},
		map[string]any{"reference": "ev_receipt"}, map[string]any{"reference": "ev_flight"},
	}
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

// TestHydrateOperationSkipsWhatIsNeverAnOutput covers a kept document that is not first:
// older daemons listed it anywhere, so the rest of the list is read newest first, and a
// receipt, a flight recorder, the diagnostic copy or a document without the missing
// member is passed over on the way. The receipt and the diagnostic copy are the exact
// documents the kernel writes (pipeline_settle.rs).
func TestHydrateOperationSkipsWhatIsNeverAnOutput(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.evidenceObjects["ev_receipt"] = map[string]any{
		"provider": "boat", "native": map[string]any{"bundle": "from-a-receipt"}, "disposition": "applied", "observation": nil,
	}
	f.evidenceObjects["ev_whole"] = map[string]any{"decision": "remote", "instance": "boat", "bundle": "acme-pack"}
	f.evidenceObjects["ev_nokey"] = map[string]any{"instance": "wrong"}
	f.evidenceObjects["ev_diag"] = map[string]any{
		"state": "succeeded", "summary": "", "error": nil, "artifacts": []any{},
		"output": map[string]any{"bundle": "from-the-diagnostic-copy"},
	}
	f.evidenceObjects["ev_flight"] = map[string]any{"kind": "flight_recorder", "bundle": "from-the-flight-recorder"}
	client := newDaemonClient(f.socket)

	// A Result that carries nothing but its evidence, the kept document neither first
	// nor last.
	pointerless := map[string]any{"artifacts": []any{
		map[string]any{"reference": "ev_receipt"}, map[string]any{"reference": "ev_whole"},
		map[string]any{"reference": "ev_diag"}, map[string]any{"reference": "ev_flight"},
	}}
	got, err := client.hydrateOperation(t.Context(), contract.Operation{ID: "op_1", State: contract.OperationStateSucceeded, Result: &pointerless})
	if err != nil || (*got.Result)["bundle"] != "acme-pack" {
		t.Fatalf("the output was read from the wrong document: %v, %v", *got.Result, err)
	}

	// A brief Result that lacks a member: a document without it is not the output.
	brief := map[string]any{
		"instance":  "boat",
		"artifacts": []any{map[string]any{"reference": "ev_nokey"}, map[string]any{"reference": "ev_whole"}},
	}
	op := contract.Operation{ID: "op_run", Capability: capability.OffloadRunV1, State: contract.OperationStateSucceeded, Result: &brief}
	got, err = client.hydrateOperation(t.Context(), op, "decision")
	if err != nil || (*got.Result)["decision"] != "remote" {
		t.Fatalf("the member was read from the wrong document: %v, %v", *got.Result, err)
	}

	// Nothing in the list carries the member: the Result is left as it came.
	f.evidenceObjects["ev_whole"] = map[string]any{"instance": "boat"}
	got, err = client.hydrateOperation(t.Context(), op, "decision")
	if err != nil || !reflect.DeepEqual(*got.Result, brief) {
		t.Fatalf("a list without the output changed the Result: %v, %v", *got.Result, err)
	}

	// A verb's own output may name a provider, or an output: only the kernel's exact
	// documents are passed over.
	for name, output := range map[string]map[string]any{
		"names a provider": {"provider": "boat", "native": map[string]any{"id": "sbx_1"}, "machine": "boat/probe"},
		"nests an output": {
			"state": "ready", "summary": "s", "error": nil, "artifacts": []any{},
			"output": map[string]any{"lines": float64(3)}, "machine": "boat/probe",
		},
	} {
		f.evidenceObjects["ev_verb"] = output
		only := map[string]any{"artifacts": []any{map[string]any{"reference": "ev_verb"}}}
		got, err := client.hydrateOperation(t.Context(), contract.Operation{ID: "op_2", State: contract.OperationStateSucceeded, Result: &only})
		if err != nil || (*got.Result)["machine"] != "boat/probe" {
			t.Fatalf("a verb output that %s was passed over: %v, %v", name, *got.Result, err)
		}
	}
}

func TestAnEmptyPointedDocumentLeavesThePointer(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.evidenceObjects["ev_empty"] = map[string]any{}
	f.evidenceObjects["ev_other"] = map[string]any{"bundle": "wrong"}
	result := map[string]any{
		"output_artifact": "ev_empty",
		"artifacts":       []any{map[string]any{"reference": "ev_other"}, map[string]any{"reference": "ev_empty"}},
	}
	client := newDaemonClient(f.socket)
	op := contract.Operation{ID: "op_empty", State: contract.OperationStateSucceeded, Result: &result}
	for range 2 {
		got, err := client.hydrateOperation(t.Context(), op)
		if err != nil || !reflect.DeepEqual(*got.Result, result) {
			t.Fatalf("an empty pointed document changed the Result: %v, %v", *got.Result, err)
		}
		op = got
	}
	if reads := f.evidenceReadCount("ev_other"); reads != 0 {
		t.Fatalf("with a pointer in the Result, the evidence list was scanned: %d reads", reads)
	}
}

func TestFailedCheckpointAndLifecyclePreserveRefusalWithUnreadableArtifact(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	clients := map[string]daemonClient{
		"live daemon with missing artifact": newDaemonClient(f.socket),
		"zero-value daemonClient":           {},
	}

	for name, client := range clients {
		t.Run(name, func(t *testing.T) {
			cpResult := map[string]any{
				"error":           map[string]any{"code": "failed", "reason": "SW_CHECKPOINT_PINNED", "message": "checkpoint is pinned"},
				"output_artifact": "ev_missing_cp",
				"artifacts":       []any{map[string]any{"reference": "ev_missing_cp"}},
			}
			cpOp := contract.Operation{ID: "op_cp_fail", State: contract.OperationStateFailed, Result: &cpResult}
			if _, err := checkpointResult(t.Context(), client, cpOp, "retire"); err == nil || !strings.Contains(err.Error(), "SW_CHECKPOINT_PINNED") || !strings.Contains(err.Error(), "op_cp_fail") {
				t.Fatalf("checkpointResult clobbered refusal: got %v, want SW_CHECKPOINT_PINNED naming op_cp_fail", err)
			}

			lcResult := map[string]any{
				"error":           map[string]any{"code": "failed", "reason": "SW_MACHINE_EXISTS", "message": "machine already exists"},
				"output_artifact": "ev_missing_lc",
				"artifacts":       []any{map[string]any{"reference": "ev_missing_lc"}},
			}
			lcOp := contract.Operation{ID: "op_lc_fail", State: contract.OperationStateFailed, Result: &lcResult}
			if _, err := lifecycleResult(t.Context(), client, lcOp); err == nil || !strings.Contains(err.Error(), "SW_MACHINE_EXISTS") || !strings.Contains(err.Error(), "op_lc_fail") {
				t.Fatalf("lifecycleResult clobbered refusal: got %v, want SW_MACHINE_EXISTS naming op_lc_fail", err)
			}
		})
	}
}

func TestSucceededDecodePathsFailClosedOnUnreadableOutputPointer(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	clients := map[string]daemonClient{
		"live daemon with missing artifact": newDaemonClient(f.socket),
		"zero-value daemonClient":           {},
	}

	for name, client := range clients {
		t.Run(name, func(t *testing.T) {
			spilled := map[string]any{"output_artifact": "ev_missing"}
			succeeded := contract.Operation{ID: "op_ok", State: contract.OperationStateSucceeded, Result: &spilled}

			var flat map[string]any
			if err := settledFlatResult(t.Context(), client, succeeded, &flat); err == nil || !strings.Contains(err.Error(), "read output of op_ok") {
				t.Fatalf("settledFlatResult succeeded with unreadable pointer: err=%v", err)
			}

			var ingress map[string]any
			if err := decodeIngressResult(t.Context(), client, succeeded, &ingress); err == nil || !strings.Contains(err.Error(), "read output of op_ok") {
				t.Fatalf("decodeIngressResult succeeded with unreadable pointer: err=%v", err)
			}

			if _, err := vpnSettled(t.Context(), client, succeeded); err == nil || !strings.Contains(err.Error(), "read output of op_ok") {
				t.Fatalf("vpnSettled succeeded with unreadable pointer: err=%v", err)
			}

			cmd := &cobra.Command{}
			var out bytes.Buffer
			cmd.SetOut(&out)
			if err := printSetup(t.Context(), client, cmd, output.Table, succeeded); err == nil || !strings.Contains(err.Error(), "read output of op_ok") {
				t.Fatalf("printSetup succeeded with unreadable pointer: err=%v", err)
			}

			// Failed operations on the same helpers must preserve their refusal rather than
			// returning the unreadable artifact error.
			failedResult := map[string]any{
				"error":           map[string]any{"code": "failed", "reason": "SW_TEST_REFUSAL", "message": "operation refused"},
				"output_artifact": "ev_missing",
			}
			failed := contract.Operation{ID: "op_fail", State: contract.OperationStateFailed, Result: &failedResult}
			if err := settledFlatResult(t.Context(), client, failed, &flat); err == nil || !strings.Contains(err.Error(), "SW_TEST_REFUSAL") {
				t.Fatalf("settledFlatResult clobbered failed refusal: err=%v", err)
			}
			if _, err := vpnSettled(t.Context(), client, failed); err == nil || !strings.Contains(err.Error(), "SW_TEST_REFUSAL") {
				t.Fatalf("vpnSettled clobbered failed refusal: err=%v", err)
			}
			if err := printSetup(t.Context(), client, cmd, output.Table, failed); err == nil || !strings.Contains(err.Error(), "SW_TEST_REFUSAL") {
				t.Fatalf("printSetup clobbered failed refusal: err=%v", err)
			}
		})
	}
}
