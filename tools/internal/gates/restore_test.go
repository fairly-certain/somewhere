package gates_test

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// establishCapability is the Operation Intent that establishes a restored daemon's
// exclusive ownership (durability/checkpoint.md).
const establishCapability = "kernel.daemon.establish.v1"

// transferOf is the restore's transfer Operation a refusal names.
var transferOf = regexp.MustCompile(`deliver kernel\.daemon\.establish\.v1 to (op_[0-9A-Z]{26})`)

// post sends an Intent and answers the status and the body.
func post(t *testing.T, h *gates.Harness, path string, body map[string]any) (int, []byte) {
	t.Helper()
	status, data, err := h.Do(http.MethodPost, path, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, data
}

// intent is a root Intent's body for capability under key.
func intent(t *testing.T, h *gates.Harness, key, capability string, arguments map[string]any) map[string]any {
	t.Helper()
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": capability,
		"schema": schemaIn(t, h, capability), "authority": daemonID(t, h),
		"arguments": arguments, "payload_digest": digest,
	}
}

// establish delivers kernel.daemon.establish.v1 to the transfer with evidence.
func establish(t *testing.T, h *gates.Harness, transfer, key string, arguments map[string]any) (int, []byte) {
	t.Helper()
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := kernel.KernelSchema(establishCapability)
	return post(t, h, "/v1/operations/"+transfer+"/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": establishCapability, "key": key,
		"arguments": arguments, "authority": daemonID(t, h), "payload_digest": digest, "schema": schema,
	})
}

// sealOf is the seal a checkpoint's result carries.
func sealOf(t *testing.T, h *gates.Harness, id string) map[string]any {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/operations/"+id, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GET /v1/operations/%s: %d %v %s", id, status, err, data)
	}
	var op struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(data, &op); err != nil {
		t.Fatal(err)
	}
	seal, _ := op.Result["sealed"].(map[string]any)
	if seal == nil {
		t.Fatalf("%s carries no seal: %s", id, data)
	}
	return seal
}

// The checkpoint package's restore gate on the scratch harness: a checkpoint seals on the
// original, a copy of its store starts as a new incarnation under a new daemon identity at
// the next epoch, and it refuses every write, across a restart, until a person establishes
// its exclusive ownership with evidence; then it writes under the same owner.
func TestARestoredDaemonCannotWriteUntilItsOwnershipIsEstablished(t *testing.T) {
	original := gates.Start(t, gates.Options{Config: fakeConfig})
	checkpoint := submit(t, original, "checkpoint-1", "machine.checkpoint.v1", map[string]any{"machine": "fake/int-9313"})
	if state := settled(t, original, checkpoint); state != "succeeded" {
		t.Fatalf("the checkpoint %s", state)
	}
	from := daemonID(t, original)
	seal := sealOf(t, original, checkpoint)
	if seal["resource"] != "fake/int-9313" || !strings.HasPrefix(seal["boundary"].(string), from+":") {
		t.Fatalf("the seal %v", seal)
	}
	original.Kill()

	restored := gates.Start(t, gates.Options{Config: fakeConfig, RestoreFrom: original.Store})
	to := daemonID(t, restored)
	if to == from {
		t.Fatalf("the restored daemon kept the identity %s", from)
	}
	if got := sealOf(t, restored, checkpoint); got["boundary"] != seal["boundary"] {
		t.Fatalf("the restored copy's seal %v, the original's %v", got, seal)
	}

	start := intent(t, restored, "start-1", "machine.start.v1", map[string]any{"machine": "fake/int-9313"})
	status, data := post(t, restored, "/v1/intents", start)
	if status < 400 || !strings.Contains(string(data), "SW_RESTORE_UNESTABLISHED") {
		t.Fatalf("a write before the establishment: %d %s", status, data)
	}
	match := transferOf.FindStringSubmatch(string(data))
	if match == nil {
		t.Fatalf("the refusal names no transfer: %s", data)
	}
	transfer := match[1]

	// A restart before the establishment stays read-only under the restored identity.
	restored.Restart()
	if daemonID(t, restored) != to {
		t.Fatal("a restart moved the restored identity")
	}
	if status, data := post(t, restored, "/v1/intents", start); status < 400 || !strings.Contains(string(data), "SW_RESTORE_UNESTABLISHED") {
		t.Fatalf("a write after a restart: %d %s", status, data)
	}
	if status, data := establish(t, restored, transfer, "establish-0", map[string]any{"evidence": " "}); status < 400 {
		t.Fatalf("an establishment without evidence: %d %s", status, data)
	}

	status, data = establish(t, restored, transfer, "establish-1", map[string]any{"evidence": "The original harness was killed and its store is no longer served."})
	if status >= 300 {
		t.Fatalf("the establishment: %d %s", status, data)
	}
	if state := settled(t, restored, transfer); state != "succeeded" {
		t.Fatalf("the transfer %s", state)
	}
	status, data = post(t, restored, "/v1/intents", start)
	if status != http.StatusAccepted {
		t.Fatalf("a write once established: %d %s", status, data)
	}
	started := operationID(t, data)
	if state := settled(t, restored, started); state != "succeeded" {
		t.Fatalf("the start %s", state)
	}
	if owner, wrote := operationByID(t, restored, checkpoint).Owner, operationByID(t, restored, started).Owner; owner == nil || wrote == nil || *owner != *wrote {
		t.Fatalf("the start acted under %v, the checkpoint under %v", wrote, owner)
	}
}
