package cli

import (
	"bytes"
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
	"github.com/spf13/cobra"
)

func TestFollowWithApprovalFailsFastHeadlessAndNonInteractive(t *testing.T) {
	f := newFakeForged(t)
	f.asking = true
	f.capabilities = append(f.capabilities, kernel.CapabilityAnswer)
	restore := openTerminal
	t.Cleanup(func() { openTerminal = restore })
	openTerminal = func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader("y\n")), true }

	access := newDaemonAccess(f.socket, f.intents, io.Discard)

	// Headless callers (cmd == nil) must fail fast with SW_APPROVAL_REQUIRED rather than hanging.
	op, _, authority, err := access.submitRoot(t.Context(), capability.MachineStartV1, "headless-ask", false, map[string]any{"machine": "apple/int-7536"})
	if err != nil {
		t.Fatalf("submitRoot headless: %v", err)
	}
	_, err = followWithApproval(t.Context(), nil, access.client, op.ID, authority, nil)
	if errorCode(err) != "SW_APPROVAL_REQUIRED" {
		t.Fatalf("headless followWithApproval: got err=%v (code=%q), want SW_APPROVAL_REQUIRED", err, errorCode(err))
	}

	// Non-interactive commands must also fail fast with SW_APPROVAL_REQUIRED.
	niCmd := &cobra.Command{Use: "test"}
	niCmd.Flags().Bool("non-interactive", true, "")
	_ = niCmd.Flags().Set("non-interactive", "true")
	niCmd.SetContext(t.Context())
	opNI, _, authNI, err := access.submitRoot(t.Context(), capability.MachineStartV1, "ni-ask", false, map[string]any{"machine": "apple/int-7536"})
	if err != nil {
		t.Fatalf("submitRoot non-interactive: %v", err)
	}
	_, err = followWithApproval(t.Context(), niCmd, access.client, opNI.ID, authNI, nil)
	if errorCode(err) != "SW_APPROVAL_REQUIRED" {
		t.Fatalf("non-interactive followWithApproval: got err=%v (code=%q), want SW_APPROVAL_REQUIRED", err, errorCode(err))
	}

	// Interactive commands prompt on the terminal, answer, and settle.
	var errOut bytes.Buffer
	ttyCmd := &cobra.Command{Use: "test"}
	ttyCmd.SetErr(&errOut)
	ttyCmd.SetContext(t.Context())
	opTTY, _, authTTY, err := access.submitRoot(t.Context(), capability.MachineStartV1, "tty-ask", false, map[string]any{"machine": "apple/int-7536"})
	if err != nil {
		t.Fatalf("submitRoot interactive: %v", err)
	}
	settled, err := followWithApproval(t.Context(), ttyCmd, access.client, opTTY.ID, authTTY, nil)
	if err != nil {
		t.Fatalf("interactive followWithApproval: %v", err)
	}
	if settled.State != contract.OperationStateSucceeded {
		t.Fatalf("settled state = %s, want succeeded", settled.State)
	}
	if !strings.Contains(errOut.String(), "Allow it once") {
		t.Fatalf("expected approval prompt on stderr, got %q", errOut.String())
	}
}

func TestClientForCmdForwardsActiveContextHeader(t *testing.T) {
	f := newFakeMCP(t)

	// Non-default context must be forwarded via X-Sw-Context on pool/MCP calls.
	root := &cobra.Command{Use: "sw"}
	root.PersistentFlags().String("context", "", "")
	sub := &cobra.Command{Use: "pool"}
	root.AddCommand(sub)
	_ = root.PersistentFlags().Set("context", "vsware")
	sub.SetContext(t.Context())

	daemon := daemonPaths{socket: f.socket}
	if _, err := callAndFollow(sub, daemon, "", capability.MachineStartV1, map[string]any{}, "pool-ctx-key", 5*time.Second, nil); err != nil {
		t.Fatalf("callAndFollow with vsware context: %v", err)
	}

	f.mu.Lock()
	if len(f.headers) == 0 {
		f.mu.Unlock()
		t.Fatal("expected at least one MCP request")
	}
	for i, h := range f.headers {
		if got := h.Get(contextHTTPHeader); got != "vsware" {
			f.mu.Unlock()
			t.Fatalf("request %d %s = %q, want %q", i, contextHTTPHeader, got, "vsware")
		}
	}
	f.headers = nil
	f.mu.Unlock()

	// Default context must omit X-Sw-Context.
	defaultDaemon := daemonPaths{socket: f.socket, explicitContext: "default"}
	defaultClient := defaultDaemon.clientForCmd(nil)
	if defaultClient.contextName != "" {
		t.Fatalf("default contextName = %q, want empty", defaultClient.contextName)
	}
}

func TestFollowAnsweringPlanSkipsReplayedSettledParentWaitAndSurfacesChildAsk(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "sw-api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	const parentID = "op_01JBQ8M7A4C6E8G0J274N6Q8P1"
	const childID = "op_01JBQ8M7A4C6E8G0J274N6Q8C2"
	var decisionPoll atomic.Int32
	var childAnswered atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "daemon", "cursor": "dmn_1:1:1",
			"rows": []any{map[string]any{"current": map[string]any{"daemon": "dmn_1", "epoch": 1}}},
		})
	})
	mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, _ *http.Request) {
		n := decisionPoll.Add(1)
		rows := []any{}
		// Poll 1 (when replaying stale parent wait): parent decision is ALREADY answered,
		// child has not asked yet -> empty decisions View!
		// Poll 2+ (after skipping stale parent wait): child opens its decision ask!
		if n >= 2 && !childAnswered.Load() {
			rows = append(rows, map[string]any{
				"operation":  childID,
				"tree_root":  parentID,
				"action":     "machine.stage.revert.v1",
				"summary":    "revert stage",
				"answer_key": "attempt-child-1",
				"replies":    []string{"once", "reject"},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": "decisions", "cursor": "dmn_1:1:2", "rows": rows})
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		state := contract.OperationStateWaiting
		if childAnswered.Load() {
			state = contract.OperationStateSucceeded
		}
		_ = json.NewEncoder(w).Encode(contract.Operation{
			ID:         id,
			Capability: "machine.revert.v1",
			State:      state,
		})
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		after := r.URL.Query().Get("after")
		if after == "" {
			// Historical replayed parent wait entry (already answered before this follow started).
			_, _ = io.WriteString(w, "id: dmn_1:1:1\nevent: admitted\ndata: {\"kind\":\"admitted\",\"intent\":\"wait\",\"subjects\":[{\"subject\":\"attempt:"+parentID+"/attempt-1\"}]}\n\n")
			if fl != nil {
				fl.Flush()
			}
		}
		if childAnswered.Load() {
			_, _ = io.WriteString(w, "id: dmn_1:1:3\nevent: settled\ndata: {\"kind\":\"settled\",\"state\":\"succeeded\"}\n\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}
		<-r.Context().Done()
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(sock)
	var askedOps []string
	settled, err := client.followAnsweringPlan(t.Context(), parentID, "dmn_1", nil, func(op contract.Operation, attempt string, _ *contract.Interaction) error {
		askedOps = append(askedOps, op.ID+":"+attempt)
		childAnswered.Store(true)
		return nil
	})
	if err != nil {
		t.Fatalf("followAnsweringPlan failed: %v", err)
	}
	if settled.State != contract.OperationStateSucceeded {
		t.Fatalf("settled state = %s, want succeeded", settled.State)
	}
	if len(askedOps) != 1 || askedOps[0] != childID+":attempt-child-1" {
		t.Fatalf("expected only child ask %s:attempt-child-1 (never re-asking parent %s), got %v", childID, parentID, askedOps)
	}
}
