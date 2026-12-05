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

// shortenAskPendingGraceForTest shortens the grace before a follow re-reads an ask it
// cannot answer. The fakes settle or keep an ask only on a request, never with time, so
// the re-read finds the same state after 5ms as after the production 120ms.
func shortenAskPendingGraceForTest(t *testing.T) {
	t.Helper()
	old := askPendingGraceWait
	askPendingGraceWait = 5 * time.Millisecond
	t.Cleanup(func() { askPendingGraceWait = old })
}

func TestFollowWithApprovalFailsFastHeadlessAndNonInteractive(t *testing.T) {
	shortenAskPendingGraceForTest(t)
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
	// The fake's task works through one read before it completes; follow it without
	// sitting out the production poll twice.
	poll := callAndFollowPoll
	callAndFollowPoll = time.Millisecond
	t.Cleanup(func() { callAndFollowPoll = poll })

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

func TestFollowAnsweringPlanGraceWaitRecoversAutoResolvedAsk(t *testing.T) {
	t.Run("recovers when swd auto-resolves ask before grace re-read", func(t *testing.T) {
		oldGrace := askPendingGraceWait
		askPendingGraceWait = 5 * time.Millisecond
		t.Cleanup(func() { askPendingGraceWait = oldGrace })

		dir := t.TempDir()
		sock := filepath.Join(dir, "sw-api.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		const opID = "op_01JBQ8M7A4C6E8G0J274N6Q8R1"
		var resolved atomic.Bool

		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"view": "daemon", "cursor": "dmn_1:1:1",
				"arguments": map[string]string{"daemon": "dmn_1"},
				"rows":      []any{map[string]any{"current": map[string]any{"daemon": "dmn_1", "epoch": 1}}},
			})
		})
		mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, _ *http.Request) {
			rows := []any{}
			if !resolved.Load() {
				rows = append(rows, map[string]any{
					"operation":  opID,
					"tree_root":  opID,
					"action":     capability.OffloadRunV1,
					"summary":    "transient ask",
					"answer_key": "attempt-1",
					"replies":    []string{"once", "reject"},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"view": "decisions", "cursor": "dmn_1:1:1", "rows": rows})
		})
		var opPolls atomic.Int32
		mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
			n := opPolls.Add(1)
			// Poll 1 (initial check) sees Waiting; Poll 2 (grace re-read) sees swd auto-resolved it.
			state := contract.OperationStateWaiting
			if n >= 2 {
				resolved.Store(true)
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
			_, _ = io.WriteString(w, "id: dmn_1:1:1\nevent: admitted\ndata: {\"kind\":\"admitted\",\"intent\":\"wait\",\"subjects\":[{\"subject\":\"attempt:"+opID+"/attempt-1\"}]}\n\n")
			if resolved.Load() {
				_, _ = io.WriteString(w, "id: dmn_1:1:2\nevent: settled\ndata: {\"kind\":\"settled\",\"state\":\"succeeded\"}\n\n")
			}
		})
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		client := newDaemonClient(sock)
		settled, err := followWithApproval(t.Context(), nil, client, opID, "dmn_1", nil)
		if err != nil {
			t.Fatalf("expected grace re-check to recover auto-resolved ask, got err=%v", err)
		}
		if settled.State != contract.OperationStateSucceeded {
			t.Fatalf("settled state = %s, want succeeded", settled.State)
		}
		if opPolls.Load() < 2 {
			t.Fatalf("expected grace re-read of operation, got %d polls", opPolls.Load())
		}
	})

	t.Run("recovers when decisions view clears ask during grace re-read", func(t *testing.T) {
		oldGrace := askPendingGraceWait
		askPendingGraceWait = 5 * time.Millisecond
		t.Cleanup(func() { askPendingGraceWait = oldGrace })

		dir := t.TempDir()
		sock := filepath.Join(dir, "sw-api.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		const opID = "op_01JBQ8M7A4C6E8G0J274N6Q8R3"
		// The ask stays in the decisions View until the grace re-read, which is the first
		// read of it after the follow has read the Operation twice: once before it asks,
		// and once after the grace wait. Counting the reads of the View itself would not
		// say which one that is, since the follow's watcher for a child's ask reads the
		// View too, as often as it is scheduled to.
		var opReads atomic.Int32
		var cleared atomic.Bool

		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, _ *http.Request) {
			rows := []any{}
			if opReads.Load() < 2 {
				rows = append(rows, map[string]any{
					"operation":  opID,
					"tree_root":  opID,
					"action":     capability.OffloadRunV1,
					"summary":    "transient ask",
					"answer_key": "attempt-1",
				})
			} else {
				cleared.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"view": "decisions", "cursor": "dmn_1:1:1", "rows": rows})
		})
		mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
			state := contract.OperationStateWaiting
			if cleared.Load() {
				state = contract.OperationStateSucceeded
			}
			opReads.Add(1)
			_ = json.NewEncoder(w).Encode(contract.Operation{
				ID:         r.PathValue("id"),
				Capability: capability.OffloadRunV1,
				State:      state,
			})
		})
		mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: dmn_1:1:1\nevent: admitted\ndata: {\"kind\":\"admitted\",\"intent\":\"wait\",\"subjects\":[{\"subject\":\"attempt:"+opID+"/attempt-1\"}]}\n\n")
			if cleared.Load() {
				_, _ = io.WriteString(w, "id: dmn_1:1:2\nevent: settled\ndata: {\"kind\":\"settled\",\"state\":\"succeeded\"}\n\n")
			}
		})
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		client := newDaemonClient(sock)
		settled, err := followWithApproval(t.Context(), nil, client, opID, "dmn_1", nil)
		if err != nil {
			t.Fatalf("expected decisions grace re-check to recover, got err=%v", err)
		}
		if settled.State != contract.OperationStateSucceeded {
			t.Fatalf("settled state = %s, want succeeded", settled.State)
		}
	})

	t.Run("returns SW_APPROVAL_REQUIRED when ask remains pending after grace wait", func(t *testing.T) {
		oldGrace := askPendingGraceWait
		askPendingGraceWait = 5 * time.Millisecond
		t.Cleanup(func() { askPendingGraceWait = oldGrace })

		dir := t.TempDir()
		sock := filepath.Join(dir, "sw-api.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		const opID = "op_01JBQ8M7A4C6E8G0J274N6Q8R2"
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"view": "decisions", "cursor": "dmn_1:1:1",
				"rows": []any{map[string]any{
					"operation":  opID,
					"tree_root":  opID,
					"action":     capability.OffloadRunV1,
					"summary":    "still waiting",
					"answer_key": "attempt-1",
				}},
			})
		})
		mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(contract.Operation{
				ID:         r.PathValue("id"),
				Capability: capability.OffloadRunV1,
				State:      contract.OperationStateWaiting,
			})
		})
		mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: dmn_1:1:1\nevent: admitted\ndata: {\"kind\":\"admitted\",\"intent\":\"wait\",\"subjects\":[{\"subject\":\"attempt:"+opID+"/attempt-1\"}]}\n\n")
		})
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		client := newDaemonClient(sock).withContext("vsware")
		_, err = followWithApproval(t.Context(), nil, client, opID, "dmn_1", nil)
		if errorCode(err) != "SW_APPROVAL_REQUIRED" {
			t.Fatalf("expected SW_APPROVAL_REQUIRED, got %v", err)
		}
		want := "sw operation answer " + opID + " --context vsware --attempt attempt-1 --once"
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected context-qualified hint %q, got:\n%v", want, err)
		}
	})
}

func TestErrAskPendingIncludesContextWhenActiveOrExplicit(t *testing.T) {
	op := contract.Operation{ID: "op_ctx_1", Capability: capability.OffloadRunV1}

	t.Run("non-default client context included with attempt", func(t *testing.T) {
		err := errAskPending(op, "attempt-1", hintContextFor(nil, daemonClient{contextName: "vsware"}))
		for _, want := range []string{
			"sw operation answer op_ctx_1 --context vsware --attempt attempt-1 --once",
			"sw operation answer op_ctx_1 --context vsware --attempt attempt-1 --always",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("missing %q in:\n%v", want, err)
			}
		}
	})

	t.Run("non-default client context included without attempt", func(t *testing.T) {
		err := errAskPending(op, "", hintContextFor(nil, daemonClient{contextName: "vsware"}))
		for _, want := range []string{
			"sw view decisions --context vsware",
			"sw operation follow op_ctx_1 --context vsware",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("missing %q in:\n%v", want, err)
			}
		}
	})

	t.Run("explicit --context default flag is preserved in hint", func(t *testing.T) {
		root := &cobra.Command{Use: "sw"}
		root.PersistentFlags().String("context", "", "")
		sub := &cobra.Command{Use: "run"}
		root.AddCommand(sub)
		_ = root.PersistentFlags().Set("context", "default")

		ctxName := hintContextFor(sub, daemonClient{})
		if ctxName != "default" {
			t.Fatalf("hintContextFor explicit --context default = %q, want default", ctxName)
		}
		err := errAskPending(op, "attempt-1", ctxName)
		if !strings.Contains(err.Error(), "sw operation answer op_ctx_1 --context default --attempt attempt-1 --once") {
			t.Fatalf("expected --context default in hint:\n%v", err)
		}
	})

	t.Run("implicit default context omits --context flag", func(t *testing.T) {
		root := &cobra.Command{Use: "sw"}
		root.PersistentFlags().String("context", "", "")
		sub := &cobra.Command{Use: "run"}
		root.AddCommand(sub)

		ctxName := hintContextFor(sub, daemonClient{})
		if ctxName != "" {
			t.Fatalf("hintContextFor implicit default = %q, want empty", ctxName)
		}
		err := errAskPending(op, "attempt-1", ctxName)
		if strings.Contains(err.Error(), "--context") {
			t.Fatalf("unexpected --context in implicit default hint:\n%v", err)
		}
	})
}
