package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func idleNonTTYPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})
	return r
}

func decodeSingleStructuredError(t *testing.T, stdout string) structuredErrorResponse {
	t.Helper()
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		t.Fatal("expected single JSON error object on stdout, got empty output")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var resp structuredErrorResponse
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("stdout is not valid JSON (%v):\n%s", err, stdout)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout contained trailing content after single JSON document (err=%v trailing=%v):\n%s", err, trailing, stdout)
	}
	if resp.Error.Code == "" {
		t.Fatalf("missing error.code in %s", stdout)
	}
	if resp.Error.Reason == nil || *resp.Error.Reason == "" {
		t.Fatalf("missing error.reason in %s", stdout)
	}
	return resp
}

func TestAgentContractNonTTYJSONErrorsAcrossLifecycleCommands(t *testing.T) {
	runWithIdlePipe := func(t *testing.T, socket, intents string, args ...string) (string, error) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cfg := config.Config{Fleet: config.Fleet{LocalName: "mac"}}
		cmd := NewRootCommand(Dependencies{
			In:           idleNonTTYPipe(t),
			Out:          &stdout,
			ErrOut:       &stderr,
			DaemonSocket: socket,
			IntentDir:    intents,
			LoadConfig:   func(config.Options) (config.Config, error) { return cfg, nil },
		})
		cmd.SetArgs(args)
		err := cmd.Execute()
		if err != nil && strings.TrimSpace(stdout.String()) == "" {
			t.Logf("empty stdout for args=%v err=%v stderr=%q", args, err, stderr.String())
		}
		return stdout.String(), err
	}

	t.Run("machine create validation refusal", func(t *testing.T) {
		f := newFakeForged(t)
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "create", "bad-vm", "--ttl", "10s")
		if err == nil {
			t.Fatal("expected error for invalid --ttl")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_MACHINE_TTL_INVALID" {
			t.Fatalf("reason = %q, want SW_MACHINE_TTL_INVALID", *resp.Error.Reason)
		}
		if resp.Error.Hint == nil || *resp.Error.Hint == "" {
			t.Fatalf("expected error.hint, got %+v", resp)
		}
		if resp.NextCommand == "" {
			t.Fatalf("expected non-empty next_command, got %+v", resp)
		}
	})

	t.Run("exec validation refusal with --stdin none", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "exec", "int-9054", "--stdin", "none")
		if err == nil {
			t.Fatal("expected error for missing command")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_EXEC_COMMAND_REQUIRED" {
			t.Fatalf("reason = %q, want SW_EXEC_COMMAND_REQUIRED", *resp.Error.Reason)
		}
		if resp.NextCommand == "" {
			t.Fatalf("expected non-empty next_command, got %+v", resp)
		}
	})

	t.Run("exec idle pipe under --non-interactive refuses with SW_EXEC_STDIN_AMBIGUOUS", func(t *testing.T) {
		fireExecStdinTimer(t)()
		f := startExecFakeDaemon(t)
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--context", "ops", "--non-interactive", "-o", "json", "exec", "int-9054", "--cwd", "/work", "--clean-env", "--timeout", "30s", "--", "true")
		if err == nil {
			t.Fatal("expected SW_EXEC_STDIN_AMBIGUOUS for idle open pipe under --non-interactive")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_EXEC_STDIN_AMBIGUOUS" {
			t.Fatalf("reason = %q, want SW_EXEC_STDIN_AMBIGUOUS", *resp.Error.Reason)
		}
		for _, want := range []string{"--context ops", "--non-interactive", "-o json", "--cwd /work", "--clean-env", "--timeout 30s", "--stdin none", "-- true"} {
			if !strings.Contains(resp.NextCommand, want) {
				t.Fatalf("next_command = %q, want substring %q", resp.NextCommand, want)
			}
		}
	})

	t.Run("exec non-zero exit emits single combined JSON error document", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 7, "partial\n", "boom\n", nil
		}
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "exec", "int-9054", "--stdin", "none", "--", "false")
		if err == nil {
			t.Fatal("expected exit error")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_EXEC_FAILED" {
			t.Fatalf("reason = %q, want SW_EXEC_FAILED", *resp.Error.Reason)
		}
		if resp.Error.Hint == nil || strings.TrimSpace(*resp.Error.Hint) == "" {
			t.Fatalf("expected non-empty error.hint, got %+v", resp)
		}
		if strings.TrimSpace(resp.NextCommand) == "" {
			t.Fatalf("expected non-empty next_command, got %+v", resp)
		}
		var combined execJSONErrorRecord
		if decErr := json.Unmarshal([]byte(stdout), &combined); decErr != nil {
			t.Fatalf("failed to unmarshal combined exec error: %v", decErr)
		}
		if combined.ExitCode != 7 || combined.Stdout != "partial\n" || combined.Stderr != "boom\n" || combined.Machine != "firecracker/int-9054" {
			t.Fatalf("unexpected combined exec record: %+v", combined)
		}
	})

	t.Run("machine create --count failure emits non-empty hint and next_command", func(t *testing.T) {
		f := newFakeForged(t)
		f.lifecycleFailure = func(op *contract.Operation) *contract.ErrorDetail {
			if name := (*op.Arguments)["machine"]; name == "sim-2" {
				return childFailed("SW_MACHINE_EXISTS: sim-2 already exists")
			}
			return nil
		}
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "create", "sim", "--count", "2")
		if err == nil {
			t.Fatal("expected SW_MACHINE_CREATE_INCOMPLETE error")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_MACHINE_CREATE_INCOMPLETE" {
			t.Fatalf("reason = %q, want SW_MACHINE_CREATE_INCOMPLETE", *resp.Error.Reason)
		}
		if resp.Error.Hint == nil || strings.TrimSpace(*resp.Error.Hint) == "" {
			t.Fatalf("expected non-empty error.hint, got %+v", resp)
		}
		if !strings.Contains(resp.NextCommand, "machine list") {
			t.Fatalf("expected machine list next_command, got %q", resp.NextCommand)
		}
	})

	t.Run("exec -o json unwritable --log-file emits single structured error", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, "ok\n", "", nil
		}
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(blocker, "out.log")
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "exec", "int-9054", "--stdin", "none", "--log-file", logPath, "--", "true")
		if err == nil {
			t.Fatal("expected error for unwritable --log-file")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_EXEC_LOG_WRITE_FAILED" {
			t.Fatalf("reason = %q, want SW_EXEC_LOG_WRITE_FAILED", *resp.Error.Reason)
		}
		if resp.Error.Hint == nil || strings.TrimSpace(*resp.Error.Hint) == "" {
			t.Fatalf("expected non-empty error.hint, got %+v", resp)
		}
		if strings.TrimSpace(resp.NextCommand) == "" {
			t.Fatalf("expected non-empty next_command, got %+v", resp)
		}
	})

	t.Run("machine create --count -o jsonl failure rows include hint and next_command", func(t *testing.T) {
		f := newFakeForged(t)
		f.lifecycleFailure = func(op *contract.Operation) *contract.ErrorDetail {
			if name := (*op.Arguments)["machine"]; name == "sim-2" {
				return childFailed("SW_MACHINE_EXISTS: sim-2 already exists")
			}
			return nil
		}
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "jsonl", "machine", "create", "sim", "--count", "2")
		if err == nil {
			t.Fatal("expected SW_MACHINE_CREATE_INCOMPLETE error")
		}
		lines := strings.Split(strings.TrimSpace(stdout), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 JSONL rows, got %d:\n%s", len(lines), stdout)
		}
		failedRows := 0
		for _, line := range lines {
			var row createdMachine
			if decErr := json.Unmarshal([]byte(line), &row); decErr != nil {
				t.Fatalf("invalid JSONL row %q: %v", line, decErr)
			}
			if row.Status != "failed" {
				continue
			}
			failedRows++
			if row.Error == nil {
				t.Fatalf("expected error payload on failed row %+v", row)
			}
			if row.Error.Error.Hint == nil || strings.TrimSpace(*row.Error.Error.Hint) == "" {
				t.Fatalf("expected non-empty error.hint on failed JSONL row, got %+v", row.Error)
			}
			if strings.TrimSpace(row.Error.NextCommand) == "" {
				t.Fatalf("expected non-empty next_command on failed JSONL row, got %+v", row.Error)
			}
		}
		if failedRows != 1 {
			t.Fatalf("expected 1 failed JSONL row, got %d:\n%s", failedRows, stdout)
		}
	})

	t.Run("exec daemon refusal with --stdin none", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			reason := "SW_MACHINE_NOT_RUNNING"
			hint := "Start it with 'sw machine start int-9054'."
			return 0, "", "", &contract.ErrorDetail{Code: contract.ErrorCodeFailed, Reason: &reason, Message: "machine is stopped", Hint: &hint}
		}
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "exec", "int-9054", "--stdin", "none", "--", "true")
		if err == nil {
			t.Fatal("expected error for stopped machine")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_MACHINE_NOT_RUNNING" {
			t.Fatalf("reason = %q, want SW_MACHINE_NOT_RUNNING", *resp.Error.Reason)
		}
		if resp.NextCommand != "sw machine start int-9054" {
			t.Fatalf("next_command = %q, want %q", resp.NextCommand, "sw machine start int-9054")
		}
	})

	t.Run("machine start missing machine", func(t *testing.T) {
		f := newFakeForged(t)
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "start", "missing-vm")
		if err == nil {
			t.Fatal("expected error for missing machine on start")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_RESOURCE_UNKNOWN" {
			t.Fatalf("reason = %q, want SW_RESOURCE_UNKNOWN", *resp.Error.Reason)
		}
		if resp.NextCommand == "" {
			t.Fatalf("expected non-empty next_command, got %+v", resp)
		}
	})

	t.Run("machine stop missing machine", func(t *testing.T) {
		f := newFakeForged(t)
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "stop", "missing-vm")
		if err == nil {
			t.Fatal("expected error for missing machine on stop")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_RESOURCE_UNKNOWN" {
			t.Fatalf("reason = %q, want SW_RESOURCE_UNKNOWN", *resp.Error.Reason)
		}
		if resp.NextCommand == "" {
			t.Fatalf("expected non-empty next_command, got %+v", resp)
		}
	})

	t.Run("machine destroy confirmation required returns single JSON with next_command", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, `{"repositories":[],"workspace_absent":true}`, "", nil
		}
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "destroy", "int-9054")
		if err == nil {
			t.Fatal("expected confirmation required error")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("reason = %q, want SW_MACHINE_CONFIRMATION_REQUIRED", *resp.Error.Reason)
		}
		if resp.Error.Hint == nil || *resp.Error.Hint == "" {
			t.Fatalf("expected error.hint, got %+v", resp)
		}
		if !strings.Contains(resp.NextCommand, "machine destroy") || !strings.Contains(resp.NextCommand, "--yes") {
			t.Fatalf("unexpected next_command = %q", resp.NextCommand)
		}
	})

	t.Run("machine destroy unsafe returns single JSON with next_command", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, `{"repositories":[{"path":"services/api","present":true,"changed":2}]}`, "", nil
		}
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "destroy", "int-9054")
		if err == nil {
			t.Fatal("expected unsafe refusal")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_MACHINE_UNSAFE" {
			t.Fatalf("reason = %q, want SW_MACHINE_UNSAFE", *resp.Error.Reason)
		}
		if strings.Contains(resp.NextCommand, "--yes") || !strings.Contains(resp.NextCommand, "--dry-run") {
			t.Fatalf("unsafe next_command must be non-destructive preview without --yes, got %q", resp.NextCommand)
		}
		detailsMap, ok := resp.Details.(map[string]any)
		if !ok {
			t.Fatalf("expected details object with analysis, got %T (%v)", resp.Details, resp.Details)
		}
		issues, ok := detailsMap["issues"].([]any)
		if !ok || len(issues) == 0 {
			t.Fatalf("expected non-empty details.issues, got %v", detailsMap)
		}
	})

	t.Run("machine destroy --force without --yes on machine with work at risk returns dry-run next_command", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, `{"repositories":[{"path":"services/api","present":true,"changed":2}]}`, "", nil
		}
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "destroy", "int-9054", "--force")
		if err == nil {
			t.Fatal("expected confirmation required error")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_MACHINE_CONFIRMATION_REQUIRED" {
			t.Fatalf("reason = %q, want SW_MACHINE_CONFIRMATION_REQUIRED", *resp.Error.Reason)
		}
		if strings.Contains(resp.NextCommand, "--yes") || !strings.Contains(resp.NextCommand, "--dry-run") {
			t.Fatalf("next_command with work at risk must be non-destructive --dry-run (not --yes), got %q", resp.NextCommand)
		}
		detailsMap, ok := resp.Details.(map[string]any)
		if !ok {
			t.Fatalf("expected details object with analysis, got %T (%v)", resp.Details, resp.Details)
		}
		issues, ok := detailsMap["issues"].([]any)
		if !ok || len(issues) == 0 {
			t.Fatalf("expected non-empty details.issues, got %v", detailsMap)
		}
	})

	t.Run("machine cp invalid target returns single JSON with hint and next_command", func(t *testing.T) {
		f := newFakeForged(t)
		stdout, err := runWithIdlePipe(t, f.socket, f.intents, "--non-interactive", "-o", "json", "machine", "cp", "./local-a", "./local-b")
		if err == nil {
			t.Fatal("expected target invalid error")
		}
		resp := decodeSingleStructuredError(t, stdout)
		if *resp.Error.Reason != "SW_CP_TARGET_INVALID" {
			t.Fatalf("reason = %q, want SW_CP_TARGET_INVALID", *resp.Error.Reason)
		}
		if resp.Error.Hint == nil || *resp.Error.Hint == "" {
			t.Fatalf("expected error.hint, got %+v", resp)
		}
		if resp.NextCommand == "" {
			t.Fatalf("expected non-empty next_command, got %+v", resp)
		}
	})
}

func TestStructuredErrorPopulatesNextCommand(t *testing.T) {
	unknownReason := "SW_OUTCOME_UNKNOWN"
	unknownErr := (&daemonRefusal{
		operation: "op_01JBQ8M7A4C6E8G0J274N6Q8S1",
		detail:    contract.ErrorDetail{Code: contract.ErrorCodeOutcomeUnknown, Reason: &unknownReason, Message: "outcome unknown"},
	}).asCLIError()
	unknownResp := structuredError(unknownErr)
	if unknownResp.NextCommand != "sw operation follow op_01JBQ8M7A4C6E8G0J274N6Q8S1" {
		t.Fatalf("outcome unknown next_command = %q", unknownResp.NextCommand)
	}
	if unknownResp.Operation != "op_01JBQ8M7A4C6E8G0J274N6Q8S1" {
		t.Fatalf("outcome unknown operation = %q", unknownResp.Operation)
	}

	boundaryReason := "SW_CONTEXT_BOUNDARY_VIOLATION"
	boundaryErr := (&daemonRefusal{
		detail: contract.ErrorDetail{
			Code:    contract.ErrorCodeFailed,
			Reason:  &boundaryReason,
			Message: `machine owned by context "ops"`,
		},
	}).asCLIError()
	boundaryResp := structuredError(boundaryErr)
	if boundaryResp.NextCommand != "sw context use ops" {
		t.Fatalf("context boundary next_command = %q", boundaryResp.NextCommand)
	}

	// Hint extraction prefers concrete runnable command over placeholder with <...>.
	hint := "Try 'sw machine create <name>' or `sw machine list --fresh`."
	if got := extractNextCommandFromHint(hint); got != "sw machine list --fresh" {
		t.Fatalf("extractNextCommandFromHint = %q, want %q", got, "sw machine list --fresh")
	}
}
