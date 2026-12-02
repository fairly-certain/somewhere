package cli

import (
	"bytes"
	"io"
	"strings"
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
