package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// A settled revert, fork or retire prints its result member, and a failed one returns the
// daemon's refusal with its reason.
func TestCheckpointResultsRenderAndRefusalsCarryTheirReason(t *testing.T) {
	result := map[string]any{
		"fork": map[string]any{"machine": "docker/src", "checkpoint": "op_1", "capture": "sha256:c", "kept": false,
			"copies": []any{map[string]any{"machine": "a", "state": "running", "identity": map[string]any{"machine_id": "1f"}}}},
	}
	op := contract.Operation{State: contract.OperationStateSucceeded, Result: &result}
	fork, err := checkpointResult(t.Context(), daemonClient{}, op, "fork")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := renderCheckpointResult(&out, "fork", fork); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"docker/src forked from checkpoint op_1", "a: running, machine ID 1f", "disk only"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %q", want, out.String())
		}
	}
	refused := map[string]any{"error": map[string]any{"code": "failed", "reason": "SW_CHECKPOINT_PINNED", "message": "nothing was removed"}}
	failed := contract.Operation{ID: "op_2", State: contract.OperationStateFailed, Result: &refused}
	if _, err := checkpointResult(t.Context(), daemonClient{}, failed, "retire"); err == nil || !strings.Contains(err.Error(), "SW_CHECKPOINT_PINNED") || !strings.Contains(err.Error(), "op_2") {
		t.Fatalf("want the pinned refusal naming op_2, got %v", err)
	}
}

func TestMachineCheckpointCreateSubmitsCapabilityAndRenders(t *testing.T) {
	f := startExecFakeDaemon(t)
	stdout, _, err := f.run("", "machine", "checkpoint", "create", "firecracker/int-9054")
	if err != nil {
		t.Fatalf("checkpoint create failed: %v", err)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capabilityCheckpoint {
		t.Fatalf("sent=%+v", f.sent)
	}
	if f.sent[0].Arguments["machine"] != "firecracker/int-9054" {
		t.Fatalf("args=%+v", f.sent[0].Arguments)
	}
	for _, want := range []string{"checkpoint sealed for firecracker/int-9054", "(stopped)", "(op_"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in %q", want, stdout)
		}
	}

	jsonOut, _, err := f.run("", "-o", "json", "machine", "checkpoint", "create", "firecracker/int-9054")
	if err != nil {
		t.Fatalf("checkpoint create -o json failed: %v", err)
	}
	for _, want := range []string{`"checkpoint": "op_`, `"operation": "op_`, `"machine": {`} {
		if !strings.Contains(jsonOut, want) {
			t.Fatalf("missing %q in json output: %s", want, jsonOut)
		}
	}
}

func TestMachineCheckpointCreateIncludesCaptureAndHint(t *testing.T) {
	t.Run("capture on machine result", func(t *testing.T) {
		var out bytes.Buffer
		err := renderCheckpointCreateResult(&out, "boat/vm1", "op_cp1", "snap_abc123", map[string]any{
			"machine":  "boat/vm1",
			"observed": "stopped",
			"capture":  "snap_abc123",
		})
		if err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, want := range []string{
			"checkpoint sealed for boat/vm1 (stopped) (op_cp1) capture snap_abc123",
			"Next: sw machine create <name> --from-snapshot snap_abc123",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %q in %q", want, got)
			}
		}
	})

	t.Run("capture falls back to sealed member", func(t *testing.T) {
		res := map[string]any{
			"sealed": map[string]any{"capture": "snap_from_sealed"},
		}
		op := contract.Operation{ID: "op_cp2", State: contract.OperationStateSucceeded, Result: &res}
		if got := checkpointCapture(op, map[string]any{}); got != "snap_from_sealed" {
			t.Fatalf("checkpointCapture = %q, want snap_from_sealed", got)
		}
	})
}
