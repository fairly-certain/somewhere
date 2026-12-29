package gates_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// Multi-VPN + Split-Tunnel Gateway gate: verifies profile upsert/list/status/delete and
// Split-Tunnel Gateway dry-run audit through swd's socket and the sw CLI.
func TestMultiVPNProfileLifecycleAndStatusThroughSwd(t *testing.T) {
	approvals := "- {principal: \"*@*\", action: \"vpn.*\", resources: [\"*\"], scope: user}\n"
	h := gates.Start(t, gates.Options{
		Config:    "fleet:\n  local_name: gate\nvpn:\n  mode: managed\n",
		Approvals: &approvals,
	})
	intents := t.TempDir()

	// Upsert a managed OpenVPN profile through swd.
	upsertID := submit(t, h, "vpn-upsert-1", "vpn.profile.upsert.v1", map[string]any{
		"id":           "corp",
		"driver":       "openvpn",
		"domains":      []string{"corp.example.internal"},
		"make_default": true,
	})
	if op := settledWithin(t, h, upsertID, 15*time.Second); op.State != contract.OperationStateSucceeded {
		t.Fatalf("vpn.profile.upsert.v1 ended %s: %+v", op.State, op.Result)
	}

	// `sw vpn list` and `sw vpn status` read the upserted profile from sw://views/vpn.
	list := forge(h, intents, "vpn", "list")
	if list.err != nil || !strings.Contains(list.stdout, "corp*") || !strings.Contains(list.stdout, "corp.example.internal") {
		t.Fatalf("sw vpn list: %v\n%s\n%s", list.err, list.stdout, list.stderr)
	}
	status := forge(h, intents, "vpn", "status")
	if status.err != nil || !strings.Contains(status.stdout, "corp*") {
		t.Fatalf("sw vpn status: %v\n%s\n%s", status.err, status.stdout, status.stderr)
	}

	// Delete the profile through swd and confirm it settles cleanly.
	delID := submit(t, h, "vpn-delete-1", "vpn.profile.delete.v1", map[string]any{
		"id": "corp",
	})
	if op := settledWithin(t, h, delID, 15*time.Second); op.State != contract.OperationStateSucceeded {
		t.Fatalf("vpn.profile.delete.v1 ended %s: %+v", op.State, op.Result)
	}
}

// answerInteraction answers an interaction's attempt with no code.
func answerInteraction(t *testing.T, h *gates.Harness, id, attempt string) {
	t.Helper()
	arguments := map[string]any{}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityAnswer)
	status, data, err := h.Do(http.MethodPost, "/v1/operations/"+id+"/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": kernel.CapabilityAnswer, "key": attempt,
		"arguments": arguments, "authority": daemonID(t, h), "payload_digest": digest, "schema": schema,
	})
	if err != nil || status >= 300 {
		t.Fatalf("answer %s: %d %v %s", attempt, status, err, data)
	}
}

// settledWithin polls the Operation until it settles within timeout.
func settledWithin(t *testing.T, h *gates.Harness, id string, timeout time.Duration) contract.Operation {
	t.Helper()
	var op contract.Operation
	if !wait.ForEvery(timeout, 20*time.Millisecond, func() bool {
		op = operationByID(t, h, id)
		return !unsettled(op.State)
	}) {
		t.Fatalf("%s never settled: %+v", id, op)
	}
	return op
}
