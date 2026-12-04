package cli

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// A refusal prints its message once. Under -o json, yaml or jsonl the operation commands
// print the contract's error document for a refusal and the Operation record otherwise,
// as forge fleet wake does; jsonl is one line, or the journal entries of an Operation
// followed with --wait. An abandon prints the Operation once it settled, not the state
// it had before the abandon.
func TestTheOperationCommandsPrintRefusalsOnceAndHonourTheOutputFormat(t *testing.T) {
	f := newFakeForged(t)
	const message = "op_refused cannot be undone by Forge: machine.stage.companion.v1 declares no compensation."

	_, _, err := f.run(t, "operation", "undo", "op_refused")
	if errorCode(err) != "SW_UNDO_NO_COMPENSATION" || strings.Count(err.Error(), message) != 1 || !strings.Contains(err.Error(), "Hint: Its effect remains") {
		t.Fatalf("the refusal: %v", err)
	}
	for _, format := range []string{"json", "jsonl"} {
		stdout, _, err := f.run(t, "operation", "undo", "op_refused", "-o", format)
		var refusal contract.ErrorResponse
		if errorCode(err) != "SW_UNDO_NO_COMPENSATION" || json.Unmarshal([]byte(stdout), &refusal) != nil ||
			refusal.Error.Reason == nil || *refusal.Error.Reason != "SW_UNDO_NO_COMPENSATION" || refusal.Error.Message != message {
			t.Fatalf("-o %s refusal: %v\n%s", format, err, stdout)
		}
		if format == "jsonl" && strings.Count(strings.TrimSpace(stdout), "\n") != 0 {
			t.Fatalf("-o jsonl refusal is more than one line:\n%s", stdout)
		}
	}
	stdout, _, err := f.run(t, "operation", "undo", "op_01JBQ8M7A4C6E8G0J274N6Q8S9", "-o", "yaml")
	if err != nil || !strings.Contains(stdout, "capability: machine.delete.v1") {
		t.Fatalf("-o yaml undo: %v\n%s", err, stdout)
	}

	stdout, _, err = f.run(t, "operation", "undo", "op_01JBQ8M7A4C6E8G0J274N6Q8S9", "--wait", "-o", "jsonl")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if err != nil || len(lines) != 5 || !strings.Contains(lines[0], `"kind":"accepted"`) || !strings.Contains(lines[4], `"kind":"settled"`) {
		t.Fatalf("--wait -o jsonl: %v\n%s", err, stdout)
	}

	stdout, _, err = f.run(t, "operation", "abandon", "op_01JBQ8M7A4C6E8G0J274N6Q8WT", "--consequence", "gate run", "-o", "json")
	var abandoned contract.Operation
	if err != nil || json.Unmarshal([]byte(stdout), &abandoned) != nil || abandoned.State != contract.OperationStateFailed {
		t.Fatalf("-o json abandon: %v\n%s", err, stdout)
	}

	for _, args := range [][]string{{"generations"}, {"readiness", "aws"}} {
		stdout, _, err := f.run(t, append(args, "-o", "jsonl")...)
		var document map[string]any
		if err != nil || strings.Count(strings.TrimSpace(stdout), "\n") != 0 || json.Unmarshal([]byte(stdout), &document) != nil || document["view"] != args[0] {
			t.Fatalf("%s -o jsonl: %v\n%s", args[0], err, stdout)
		}
	}
}

// forge operation steer and queue post kernel.operation.steer.v1 and queue.v1 to the
// Operation with the members wrapped as arguments, under a key derived from the Operation
// and the members, so running the same command again names the same Intent. Arguments that
// are not a JSON object are refused before anything is sent.
func TestOperationSteerAndQueueSendTheMembersUnderADerivedKey(t *testing.T) {
	f := newFakeForged(t)
	const id = "op_01JBQ8M7A4C6E8G0J274N6Q8WT"
	for _, verb := range []string{"steer", "queue", "steer"} {
		stdout, _, err := f.run(t, "operation", verb, id, `{"offline": true}`, "-o", "json")
		var op contract.Operation
		if err != nil || json.Unmarshal([]byte(stdout), &op) != nil || op.ID != id {
			t.Fatalf("%s: %v\n%s", verb, err, stdout)
		}
	}
	if len(f.sent) != 3 || f.sent[0].Capability != "kernel.operation.steer.v1" || f.sent[1].Capability != "kernel.operation.queue.v1" ||
		f.sent[0].Key != f.sent[2].Key || !strings.HasPrefix(f.sent[0].Key, "steer-"+id+"-") || !strings.HasPrefix(f.sent[1].Key, "queue-"+id+"-") {
		t.Fatalf("sent %+v", f.sent)
	}
	if members, _ := f.sent[0].Arguments["arguments"].(map[string]any); members["offline"] != true {
		t.Fatalf("arguments %v", f.sent[0].Arguments)
	}
	if _, _, err := f.run(t, "operation", "steer", id, `[1]`); errorCode(err) != "SW_INTENT_ARGUMENTS" || len(f.sent) != 3 {
		t.Fatalf("a non-object: %v", err)
	}
}

// forge operation cancel posts kernel.operation.cancel.v1 to the Operation under the key
// cancel-<operation> with no arguments, so running it again names the same Intent; it
// prints the Operation, follows it to its settlement with --wait, and prints a refusal's
// error document under -o json.
func TestOperationCancelSendsTheCancelUnderAKeyOfTheOperation(t *testing.T) {
	f := newFakeForged(t)
	const id = "op_01JBQ8M7A4C6E8G0J274N6Q8WT"
	stdout, stderr, err := f.run(t, "operation", "cancel", id, "-o", "json")
	var op contract.Operation
	if err != nil || json.Unmarshal([]byte(stdout), &op) != nil || op.ID != id || !strings.Contains(stderr, "Cancel of "+id+" admitted as cancel-"+id) {
		t.Fatalf("cancel: %v\n%s\n%s", err, stdout, stderr)
	}
	stdout, _, err = f.run(t, "operation", "cancel", id, "--wait", "-o", "json")
	if err != nil || json.Unmarshal([]byte(stdout), &op) != nil || op.State != contract.OperationStateFailed {
		t.Fatalf("cancel --wait: %v\n%s", err, stdout)
	}
	if len(f.sent) != 2 || f.sent[0].Capability != "kernel.operation.cancel.v1" || f.sent[0].Key != "cancel-"+id || f.sent[1].Key != f.sent[0].Key || len(f.sent[0].Arguments) != 0 {
		t.Fatalf("sent %+v", f.sent)
	}
	if _, _, err := f.run(t, "operation", "cancel"); err == nil {
		t.Fatal("a cancel naming no Operation ran")
	}
}

// forge operation answer takes exactly one reply and refuses an Operation the decisions
// queue does not list before it sends anything; the gates package drives a whole answer
// against the Rust forged.
func TestOperationAnswerTakesOneReplyAndNeedsAPendingAsk(t *testing.T) {
	f := newFakeForged(t)
	const id = "op_01JBQ8M7A4C6E8G0J274N6Q8WT"
	for _, args := range [][]string{{}, {"--once", "--always"}, {"--always", "--reject"}} {
		_, _, err := f.run(t, append([]string{"operation", "answer", id}, args...)...)
		if errorCode(err) != "SW_INTENT_ARGUMENTS" {
			t.Fatalf("answer %v: %v", args, err)
		}
	}
	_, _, err := f.run(t, "operation", "answer", id, "--always")
	if errorCode(err) != "SW_DECISION_NONE" {
		t.Fatalf("an Operation with no pending ask: %v", err)
	}
	if len(f.sent) != 0 {
		t.Fatalf("sent %+v", f.sent)
	}
}

func TestOperationIntentUsesWriteSafeDaemonUnavailableHint(t *testing.T) {
	// Create a Unix socket file whose listener is closed/stopped so dial returns ECONNREFUSED
	// while the socket path still exists (triggering SW_DAEMON_UNAVAILABLE).
	sock := filepath.Join(t.TempDir(), "sw-api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// Close the underlying fd without unlinking by keeping a raw socket file or blocking accept.
	// Closing a UnixListener in Go unlinks the socket unless SetUnlinkOnClose(false) is set.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()

	client := newDaemonClient(sock)
	client.retry = 0
	_, err = client.operationIntent(context.Background(), "op_01JBQ8M7A4C6E8G0J274N6Q8WT", "kernel.operation.cancel.v1", "cancel-op_01JBQ8M7A4C6E8G0J274N6Q8WT", map[string]any{})
	if errorCode(err) != "SW_DAEMON_UNAVAILABLE" {
		t.Fatalf("expected SW_DAEMON_UNAVAILABLE, got %v", err)
	}
	if !strings.Contains(err.Error(), "same Intent key") {
		t.Fatalf("expected write-safe 'same Intent key' hint, got:\n%v", err)
	}
}
