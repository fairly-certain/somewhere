package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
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

func TestOperationFollowWatchAlias(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "sw-api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	const opID = "op_01JBQ8M7A4C6E8G0J274N6Q8W1"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "daemon", "cursor": "dmn_1:1:1",
			"arguments": map[string]string{"daemon": "dmn_1"},
			"rows":      []any{map[string]any{"current": map[string]any{"daemon": "dmn_1", "epoch": 1}}},
		})
	})
	mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"view": "decisions", "cursor": "dmn_1:1:1", "rows": []any{}})
	})
	var calls atomic.Int32
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		state := contract.OperationStateRunning
		if calls.Add(1) >= 2 {
			state = contract.OperationStateSucceeded
		}
		_ = json.NewEncoder(w).Encode(contract.Operation{
			ID:         r.PathValue("id"),
			Capability: capability.OffloadRunV1,
			State:      state,
		})
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "id: dmn_1:1:2\nevent: settled\ndata: {\"kind\":\"settled\",\"state\":\"succeeded\"}\n\n")
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{
		Out:          &out,
		ErrOut:       &errOut,
		DaemonSocket: sock,
		IntentDir:    filepath.Join(dir, "intents"),
	})
	root.SetArgs([]string{"operation", "watch", opID, "-o", "json"})
	if err := root.Execute(); err != nil {
		t.Fatalf("sw operation watch failed: %v\nstderr=%s", err, errOut.String())
	}
	var op contract.Operation
	if err := json.Unmarshal(out.Bytes(), &op); err != nil || op.ID != opID || op.State != contract.OperationStateSucceeded {
		t.Fatalf("unexpected operation watch output: %+v raw=%q err=%v", op, out.String(), err)
	}
}

func TestOperationAnswerWaitFollowsAndSurfacesDescendantChildAsks(t *testing.T) {
	const parentID = "op_01JBQ8M7A4C6E8G0J274N6Q8P9"
	const childID = "op_01JBQ8M7A4C6E8G0J274N6Q8C9"

	setupTreeServer := func(t *testing.T) (sock, intents string, answeredOps *[]string) {
		t.Helper()
		dir := t.TempDir()
		sock = filepath.Join(dir, "sw-api.sock")
		intents = filepath.Join(dir, "intents")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		var parentAnswered, childAnswered atomic.Bool
		var answered []string
		answeredOps = &answered

		schemaDoc := map[string]any{
			"type":       "object",
			"properties": map[string]any{"reply": map[string]any{"type": "string"}},
		}
		schemaDigest, _ := kernel.DigestOf(schemaDoc)

		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"view": "daemon", "cursor": "dmn_1:1:1",
				"arguments": map[string]string{"daemon": "dmn_1"},
				"rows":      []any{map[string]any{"current": map[string]any{"daemon": "dmn_1", "epoch": 1}}},
			})
		})
		mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"view": "registry", "cursor": "dmn_1:1:1",
				"rows": []any{map[string]any{
					"capability": kernel.CapabilityAnswer,
					"schema_in":  string(schemaDigest),
					"schema_out": string(schemaDigest),
				}},
			})
		})
		mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, _ *http.Request) {
			rows := []any{}
			if !parentAnswered.Load() {
				rows = append(rows, map[string]any{
					"operation":  parentID,
					"tree_root":  parentID,
					"action":     capability.OffloadRunV1,
					"summary":    "allow offload.run.v1",
					"answer_key": "attempt-parent-1",
					"replies":    []string{"once", "reject"},
				})
			} else if !childAnswered.Load() {
				rows = append(rows, map[string]any{
					"operation":  childID,
					"tree_root":  parentID,
					"action":     capability.PlacementApplyV1,
					"summary":    "allow child placement.apply.v1",
					"answer_key": "attempt-child-1",
					"replies":    []string{"once", "reject"},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"view": "decisions", "cursor": "dmn_1:1:2", "rows": rows})
		})
		mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			var in contract.Intent
			_ = json.NewDecoder(r.Body).Decode(&in)
			answered = append(answered, id+":"+in.Key)
			switch id {
			case parentID:
				parentAnswered.Store(true)
				_ = json.NewEncoder(w).Encode(contract.Operation{
					ID:         parentID,
					Capability: capability.OffloadRunV1,
					State:      contract.OperationStateRunning,
				})
			case childID:
				childAnswered.Store(true)
				_ = json.NewEncoder(w).Encode(contract.Operation{
					ID:         childID,
					Capability: capability.PlacementApplyV1,
					State:      contract.OperationStateSucceeded,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			switch id {
			case parentID:
				state := contract.OperationStateWaiting
				if childAnswered.Load() {
					state = contract.OperationStateSucceeded
				}
				_ = json.NewEncoder(w).Encode(contract.Operation{
					ID:         parentID,
					Capability: capability.OffloadRunV1,
					State:      state,
				})
			case childID:
				state := contract.OperationStateWaiting
				if childAnswered.Load() {
					state = contract.OperationStateSucceeded
				}
				_ = json.NewEncoder(w).Encode(contract.Operation{
					ID:         childID,
					Capability: capability.PlacementApplyV1,
					State:      state,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			if childAnswered.Load() {
				_, _ = io.WriteString(w, "id: dmn_1:1:4\nevent: settled\ndata: {\"kind\":\"settled\",\"state\":\"succeeded\"}\n\n")
				if fl != nil {
					fl.Flush()
				}
				return
			}
			// Parent blocks waiting on child approval until childAnswered is true.
			<-r.Context().Done()
		})
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return sock, intents, answeredOps
	}

	t.Run("interactive --wait answers descendant child ask and settles", func(t *testing.T) {
		restore := openTerminal
		t.Cleanup(func() { openTerminal = restore })
		openTerminal = func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader("y\n")), true }

		sock, intents, answeredOps := setupTreeServer(t)
		var out, errOut bytes.Buffer
		root := NewRootCommand(Dependencies{
			Out:          &out,
			ErrOut:       &errOut,
			DaemonSocket: sock,
			IntentDir:    intents,
		})
		root.SetArgs([]string{"operation", "answer", parentID, "--once", "--wait", "-o", "json"})
		if err := root.Execute(); err != nil {
			t.Fatalf("operation answer --wait interactive failed: %v\nstderr=%s", err, errOut.String())
		}
		var settled contract.Operation
		if err := json.Unmarshal(out.Bytes(), &settled); err != nil || settled.State != contract.OperationStateSucceeded {
			t.Fatalf("expected settled succeeded parent, got %+v raw=%q err=%v", settled, out.String(), err)
		}
		if len(*answeredOps) != 2 || (*answeredOps)[0] != parentID+":attempt-parent-1" || (*answeredOps)[1] != childID+":attempt-child-1" {
			t.Fatalf("expected parent then child answered, got %v", *answeredOps)
		}
	})

	t.Run("non-interactive --wait surfaces child ask instead of stalling", func(t *testing.T) {
		oldGrace := askPendingGraceWait
		askPendingGraceWait = 10 * time.Millisecond
		t.Cleanup(func() { askPendingGraceWait = oldGrace })

		sock, intents, _ := setupTreeServer(t)
		var out, errOut bytes.Buffer
		root := NewRootCommand(Dependencies{
			Out:          &out,
			ErrOut:       &errOut,
			DaemonSocket: sock,
			IntentDir:    intents,
		})
		root.SetArgs([]string{"--non-interactive", "operation", "answer", parentID, "--once", "--wait"})
		err := root.Execute()
		if errorCode(err) != "SW_APPROVAL_REQUIRED" {
			t.Fatalf("expected SW_APPROVAL_REQUIRED for descendant child ask, got %v", err)
		}
		if !strings.Contains(err.Error(), childID) || !strings.Contains(err.Error(), "attempt-child-1") {
			t.Fatalf("expected child op %s and attempt-child-1 in error, got: %v", childID, err)
		}
	})
}
