package gates_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// Slice 7's remote child against the Rust forged, through Pair (rust-r2.md, commit 19):
// the harness's workflow.remote.v1 at A has one child, a wake of a machine B owns, which A's
// kernel carries to B under a proxy record. The composite waits on that record, whose
// handler presents the child at B and waits, off A's step loop, until the child settles.

// workflowApprovals lets the person run the remote workflow and wake machines.
var workflowApprovals = approvalsWithout + `- {principal: "*@*", action: "machine.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "workflow.*", resources: ["*"], scope: user}
`

// submitWorkflow submits workflow.remote.v1 at h for machine at authority under key and
// answers its Operation.
func submitWorkflow(t *testing.T, h *gates.Harness, self, key, authority, machine string) contract.Operation {
	t.Helper()
	arguments := map[string]any{"authority": authority, "machine": machine}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": "workflow.remote.v1",
		"schema": schemaIn(t, h, "workflow.remote.v1"), "authority": self,
		"arguments": arguments, "payload_digest": digest,
	})
	var op contract.Operation
	if err != nil || status != http.StatusAccepted || json.Unmarshal(data, &op) != nil {
		t.Fatalf("workflow.remote.v1 at A: %d %v %s", status, err, data)
	}
	return op
}

// carrier is the composite's child that carries the wake: its record at h, once dispatched.
func carrier(t *testing.T, h *gates.Harness, parent string) (contract.Operation, bool) {
	t.Helper()
	_, op := operationAt(t, h, parent)
	if op.Children == nil {
		return contract.Operation{}, false
	}
	for _, child := range *op.Children {
		if child.Key == "wake" && child.ID != nil {
			_, record := operationAt(t, h, *child.ID)
			return record, true
		}
	}
	return contract.Operation{}, false
}

// carried reports whether the carrier's journal so far names the Operation B admitted for
// it: the entries its stream sends before it falls quiet for half a second.
func carried(t *testing.T, h *gates.Harness, id string) bool {
	t.Helper()
	stream := openEvents(t, h, "/v1/operations/"+id+"/events")
	frames := make(chan string)
	go func() {
		defer close(frames)
		var name, data string
		for {
			line, err := stream.reader.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSuffix(line, "\n")
			switch {
			case line == "" && name != "":
				frames <- data
				name, data = "", ""
			case strings.HasPrefix(line, "event: "):
				name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	defer func() { _ = stream.response.Body.Close() }()
	for {
		select {
		case data, ok := <-frames:
			if !ok {
				return false
			}
			var entry journalEntry
			if json.Unmarshal([]byte(data), &entry) == nil && entry.Kind == "admitted" && entry.Intent == "proxied" {
				return true
			}
		case <-time.After(500 * time.Millisecond):
			return false
		}
	}
}

// startsAt is how many starts the fake instance at h ran.
func startsAt(t *testing.T, h *gates.Harness) int {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodGet, "/ledger?instance=fake", nil)
	var ledger struct {
		Effects map[string]int `json:"effects"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &ledger) != nil {
		t.Fatalf("the ledger: %d %v %s", status, err, data)
	}
	return ledger.Effects["start"]
}

// S2 remote, recovery: the workflow owner is killed once its child is carried to B and
// before it learns that the child settled. Started again, it finds the child by its key,
// in its replica of B or at B, reattaches it and completes; B admitted the child once and
// ran its wake once.
func TestTheWorkflowOwnerReattachesItsRemoteChildByKeyAfterARestart(t *testing.T) {
	p, idA, idB := relayPair(t, gates.PairSide{Approvals: &workflowApprovals}, gates.PairSide{})
	parent := submitWorkflow(t, p.A, idA, "remote-9299", idB, "fake/int-9299")
	var child contract.Operation
	within(t, 10*time.Second, "the child carried to B", func() bool {
		record, ok := carrier(t, p.A, parent.ID)
		child = record
		return ok && carried(t, p.A, record.ID)
	})
	if child.Capability != "kernel.delegation.proxy.v1" {
		t.Fatalf("the composite's child at A is %s, not its proxy record", child.Capability)
	}
	issued, _ := json.Marshal(child.Arguments)
	if !strings.Contains(string(issued), `"audience":"`+idB+`"`) {
		t.Fatalf("the proxy record does not carry the child to B: %s", issued)
	}
	p.A.Kill()
	waitMachine(t, p.B, "fake/int-9299", 15*time.Second, "running at B", func(row map[string]any, _ contract.View) bool {
		current, _ := row["current"].(map[string]any)
		return current["observed"] == "running"
	})
	p.A.Restart()
	var done contract.Operation
	took := within(t, 30*time.Second, "the composite completing after the restart", func() bool {
		var status int
		status, done = operationAt(t, p.A, parent.ID)
		return status == http.StatusOK && (done.State == contract.OperationStateSucceeded || done.State == contract.OperationStateFailed)
	})
	if done.State != contract.OperationStateSucceeded {
		data, _ := json.Marshal(done)
		t.Fatalf("the composite after the restart: %s", data)
	}
	t.Logf("the restarted owner completed the composite %s after it started again", took)
	if n := startsAt(t, p.B); n != 1 {
		t.Fatalf("B ran the child's wake %d times", n)
	}
}

// A hung peer never holds the dispatching daemon's step loop: B takes the connection and
// never answers while its control socket holds its peer routes. The carry runs off A's step
// loop, so while it hangs A admits and runs another Operation to its end and answers its
// Views, lookups and Operation reads at once. Once B answers, the child is carried and the
// composite completes.
func TestAHungPeerLeavesTheDispatchingDaemonAnswering(t *testing.T) {
	p, idA, idB := relayPair(t, gates.PairSide{Approvals: &workflowApprovals}, gates.PairSide{})
	hold := func(held bool) int {
		t.Helper()
		status, data, err := p.B.ControlDo(http.MethodPost, "/peers/hold", map[string]any{"held": held})
		var answer struct {
			Waiting int `json:"waiting"`
		}
		if err != nil || status != http.StatusOK || json.Unmarshal(data, &answer) != nil {
			t.Fatalf("hold B's peer routes: %d %v %s", status, err, data)
		}
		return answer.Waiting
	}
	hold(true)
	parent := submitWorkflow(t, p.A, idA, "remote-hung", idB, "fake/int-9299")
	within(t, 5*time.Second, "A's carry reaching B", func() bool { return hold(true) > 0 })

	quick := func(what string, fn func()) {
		t.Helper()
		started := time.Now()
		fn()
		if took := time.Since(started); took > 2*time.Second {
			t.Fatalf("%s took %s while B hung", what, took)
		}
	}
	var wakeID string
	quick("a wake of A's own machine", func() {
		status, data := wake(t, p.A, idA, "wake-own-9313", "fake/int-9313")
		if status != http.StatusAccepted {
			t.Fatalf("the wake of A's own machine: %d %s", status, data)
		}
		wakeID = operationID(t, data)
	})
	within(t, 2*time.Second, "A's own wake settling while B hung", func() bool {
		_, op := operationAt(t, p.A, wakeID)
		return op.State == contract.OperationStateSucceeded
	})
	quick("A's machines View", func() { catalogue(t, p.A) })
	quick("A's daemon View", func() { p.A.Daemon() })
	quick("a lookup by key at A", func() {
		if status, data, err := p.A.Do(http.MethodGet, "/v1/intents/remote-hung", nil); err != nil || status != http.StatusOK {
			t.Fatalf("GET /v1/intents/remote-hung: %d %v %s", status, err, data)
		}
	})
	quick("the composite's record", func() {
		_, op := operationAt(t, p.A, parent.ID)
		if op.State == contract.OperationStateSucceeded || op.State == contract.OperationStateFailed {
			t.Fatalf("the composite ended %s while B hung", op.State)
		}
		if child, ok := carrier(t, p.A, parent.ID); ok && carried(t, p.A, child.ID) {
			t.Fatal("the child was carried to B while B hung")
		}
	})

	hold(false)
	var done contract.Operation
	took := within(t, 30*time.Second, "the composite completing once B answered", func() bool {
		var status int
		status, done = operationAt(t, p.A, parent.ID)
		return status == http.StatusOK && (done.State == contract.OperationStateSucceeded || done.State == contract.OperationStateFailed)
	})
	if done.State != contract.OperationStateSucceeded {
		data, _ := json.Marshal(done)
		t.Fatalf("the composite once B answered: %s", data)
	}
	t.Logf("the composite completed %s after B answered", took)
}
