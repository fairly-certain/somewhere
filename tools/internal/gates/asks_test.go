package gates_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// decisionRows is the decisions View's rows, as the CLI reads them.
func decisionRows(t *testing.T, h *gates.Harness) []map[string]any {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/decisions", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GET /v1/views/decisions: %d %v %s", status, err, data)
	}
	var view struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("the decisions View: %v\n%s", err, data)
	}
	return view.Rows
}

// waitingOn polls the Operation under key until it waits.
func waitingOn(t *testing.T, h *gates.Harness, key string) contract.Operation {
	t.Helper()
	var status int
	var data []byte
	var err error
	var op contract.Operation
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		status, data, err = h.Do(http.MethodGet, "/v1/intents/"+key, nil)
		op = contract.Operation{}
		return err == nil && status == http.StatusOK && json.Unmarshal(data, &op) == nil && op.State == contract.OperationStateWaiting
	}) {
		t.Fatalf("%s never waited: %d %v %s", key, status, err, data)
	}
	return op
}

// R2 commit 8's client-visible result against the Rust forged: with no saved approval, a
// wake asks under the shipped writes-ask rule and waits in the decisions queue with the
// approval an always reply would save. forge operation answer --always lets it run, the
// kernel's own kernel.approval.save.v1 writes the approval into saved-approvals.yaml beside
// forge.yaml, and after a restart the next wake runs without asking.
func TestAWakeUnderAnAskWaitsInTheDecisionsQueueAndAnAlwaysAnswerOutlivesARestart(t *testing.T) {
	r := gates.StartRuntime(t, gates.RuntimeMachine{ID: idA, Name: "int-9313", State: "stopped"},
		gates.RuntimeMachine{ID: idB, Name: "int-9299", State: "running"})
	none := ""
	h := gates.Start(t, gates.Options{Config: machinesConfig(r), Approvals: &none})
	intents := t.TempDir()
	fleetOnceRead(t, h)

	asked := forge(h, intents, "fleet", "wake", "int-9313", "--key", "wake-1", "--no-wait", "-o", "json")
	op := waitingOn(t, h, "wake-1")
	if r.Starts() != 0 {
		t.Fatalf("the wake ran before anyone answered: %+v\n%s", asked, asked.stderr)
	}
	rows := decisionRows(t, h)
	if len(rows) != 1 || rows[0]["operation"] != op.ID || rows[0]["answer_key"] != "attempt-1" || rows[0]["action"] != "machine.start.v1" {
		t.Fatalf("the decisions queue: %+v", rows)
	}
	pattern, _ := rows[0]["save_pattern"].(string)
	if !strings.HasPrefix(pattern, "machine.start.v1 for ") {
		t.Fatalf("the ask offers %q", pattern)
	}

	// The wait names its attempt as the fixtures do, attempt:<operation>/attempt-<n>, keyed
	// attempt-<n>; any other key is refused with its own reason.
	if op.Waiting == nil || len(op.Waiting.Subjects) != 1 || op.Waiting.Subjects[0].Subject != "attempt:"+op.ID+"/attempt-1" {
		t.Fatalf("the wait %+v", op.Waiting)
	}
	if wrong := forge(h, intents, "operation", "answer", op.ID, "--attempt", "1", "--once"); wrong.err == nil ||
		!strings.Contains(wrong.err.Error(), "SW_INTENT_ATTEMPT_KEY") {
		t.Fatalf("an answer keyed 1: %v\n%s", wrong.err, wrong.stderr)
	}

	// The same command run again by key follows the Operation and reaches its ask, which it
	// puts to the person; with no terminal it says where to answer it, and never hangs.
	followed := make(chan ran, 1)
	go func() { followed <- forge(h, intents, "fleet", "wake", "int-9313", "--key", "wake-1") }()
	select {
	case r := <-followed:
		if r.err == nil || !strings.Contains(r.err.Error(), "SW_APPROVAL_REQUIRED") || !strings.Contains(r.err.Error(), "attempt-1") || !strings.Contains(r.err.Error(), "sw operation answer") {
			t.Fatalf("the follow did not reach the ask: %v\n%s\n%s", r.err, r.stdout, r.stderr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the follow never put the ask to the person")
	}

	answered := forge(h, intents, "operation", "answer", op.ID, "--always", "-o", "json")
	if answered.err != nil || !strings.Contains(answered.stderr, "Saving the approval "+pattern) {
		t.Fatalf("forge operation answer --always: %v\n%s\n%s", answered.err, answered.stdout, answered.stderr)
	}
	if settled := byKey(t, h, "wake-1"); settled.State != contract.OperationStateSucceeded || r.Starts() != 1 {
		t.Fatalf("the answered wake: %+v, %d starts", settled, r.Starts())
	}
	if again := forge(h, intents, "operation", "answer", op.ID, "--always"); again.err == nil {
		t.Fatal("a second answer to a settled ask was taken")
	}
	file := filepath.Join(filepath.Dir(h.Config), "saved-approvals.yaml")
	var saved []byte
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		saved, _ = os.ReadFile(file) // #nosec G304 -- the harness's own home.
		return strings.Contains(string(saved), `action: "machine.start.v1"`)
	}) {
		t.Fatalf("the approval never reached %s:\n%s", file, saved)
	}
	if rows := decisionRows(t, h); len(rows) != 0 {
		t.Fatalf("the queue still lists %+v", rows)
	}

	h.Restart()
	fleetOnceRead(t, h)
	woken, ran := act(t, h, intents, "wake", "int-9313", "wake-2")
	if woken.State != contract.OperationStateSucceeded || len(decisionRows(t, h)) != 0 {
		t.Fatalf("the wake after the restart asked: %+v\n%s", woken, ran.stderr)
	}
}
