package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestUnknownSubcommandFailsWithSuggestions(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
		deny []string
	}{
		{args: []string{"contexx", "list"}, want: []string{`unknown command "contexx" for "sw"`, "sw context\n", "sw --help"}},
		{args: []string{"machine", "lsit"}, want: []string{`unknown command "lsit" for "sw machine"`, "sw machine list", "sw machine --help"}},
		{args: []string{"provider", "nope"}, want: []string{`unknown command "nope" for "sw provider"`, "sw provider --help"}},
		{args: []string{"pr"}, want: []string{"sw provider"}, deny: []string{"sw db", "sw qa"}},
	} {
		stdout, _, err := execute(t, tc.args...)
		if err == nil {
			t.Fatalf("%v: expected failure, stdout=%q", tc.args, stdout)
		}
		if strings.Contains(stdout, "Available Commands") {
			t.Fatalf("%v: printed group help instead of failing: %q", tc.args, stdout)
		}
		if code := clierror.ExitCode(err); code != 1 {
			t.Fatalf("%v: exit=%d", tc.args, code)
		}
		message := err.Error() + "\n"
		for _, want := range append(tc.want, "SW_UNKNOWN_COMMAND") {
			if !strings.Contains(message, want) {
				t.Fatalf("%v: %q does not contain %q", tc.args, message, want)
			}
		}
		for _, deny := range tc.deny {
			if strings.Contains(message, deny) {
				t.Fatalf("%v: %q unexpectedly suggests %q", tc.args, message, deny)
			}
		}
	}
}

func TestCommandGroupWithoutArgumentsStillPrintsHelp(t *testing.T) {
	for _, args := range [][]string{{}, {"machine"}, {"provider"}, {"admin"}} {
		stdout, _, err := execute(t, args...)
		if err != nil || (!strings.Contains(stdout, "Available Commands") && !strings.Contains(stdout, "Core Commands")) {
			t.Fatalf("%v: err=%v stdout=%.200q", args, err, stdout)
		}
	}
}

func TestUsageErrorsShowTheExpectedForm(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		message  string
		expected string
		help     string
	}{
		{args: []string{"exec"}, message: "requires at least 1 arg(s), only received 0", expected: "expected sw exec", help: "sw exec --help"},
		{args: []string{"skills", "list", "--bogus"}, message: "unknown flag: --bogus", expected: "expected sw skills list [flags]", help: "sw skills list --help"},
	} {
		_, _, err := execute(t, tc.args...)
		if err == nil {
			t.Fatalf("%v: expected failure", tc.args)
		}
		for _, want := range []string{"SW_USAGE", tc.message, tc.expected, tc.help} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("%v: %q does not contain %q", tc.args, err.Error(), want)
			}
		}
	}
}

func TestEarlyFlagErrorStillEmitsRequestedJSON(t *testing.T) {
	for _, args := range [][]string{
		{"machine", "create", "int-1", "--unknown", "-o", "json"},
		{"machine", "create", "int-1", "--unknown", "--output=JSON"},
		{"machine", "create", "int-1", "-ojson", "--unknown"},
		{"machine", "create", "int-1", "--unknown", "-o=json"},
	} {
		var stdout bytes.Buffer
		root := NewRootCommand(Dependencies{Out: &stdout})
		err := ExecuteContext(t.Context(), root, args)
		var usage *clierror.Error
		if !errors.As(err, &usage) || usage.Code != "SW_USAGE" {
			t.Fatalf("%v: expected SW_USAGE, got %v", args, err)
		}
		decoder := json.NewDecoder(&stdout)
		var result structuredErrorResponse
		if err := decoder.Decode(&result); err != nil || result.Error.Reason == nil || *result.Error.Reason != "SW_USAGE" {
			t.Fatalf("%v: expected structured usage error, got %+v (%v)", args, result, err)
		}
		if err := decoder.Decode(&result); !errors.Is(err, io.EOF) {
			t.Fatalf("%v: extra output after the error: %v", args, err)
		}
	}
	var stdout bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &stdout})
	err := ExecuteContext(t.Context(), root, []string{"exec", "int-1", "--unknown", "--", "-ojson"})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("guest output flag changed host error format: stdout=%q err=%v", stdout.String(), err)
	}
}

// An agent run that sends --delegation to a command that takes none is told the forge mcp
// read that answers the same thing, and one that names an Operation as a flag to forge mcp
// call is told it is an argument (notes/2026-11-08-next-action-audit.md).
func TestAFlagMeantForAnotherCommandNamesTheCommand(t *testing.T) {
	for _, tc := range []struct {
		args []string
		next string
	}{
		{[]string{"fleet", "--delegation", "dec_1"}, "run sw mcp read machines with the same --delegation"},
		{[]string{"readiness", "daemon", "--delegation", "dec_1"}, "sw mcp read readiness --arg subject="},
		{[]string{"daemon", "status", "--delegation", "dec_1"}, "sw mcp read daemon"},
		{[]string{"mcp", "call", "kernel.operation.note.v1", "{}", "--operation", "op_1"}, `'{"operation":"op_…"`},
		{[]string{"mcp", "evidence", "ev_1", "--continuation", "x"}, "--cursor <continuation>"},
	} {
		_, _, err := execute(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.next) {
			t.Errorf("%v: %v does not name %q", tc.args, err, tc.next)
		}
	}
	_, _, err := execute(t, "machine", "exec")
	if err == nil || !strings.Contains(err.Error(), "sw exec") {
		t.Errorf("forge machine exec does not suggest forge exec: %v", err)
	}
}

func TestFleetListAndLSAliasesResolve(t *testing.T) {
	root := NewRootCommand(Dependencies{})
	for _, alias := range []string{"ls", "list"} {
		found, _, err := root.Find([]string{alias})
		if err != nil || found == nil || found.Name() != "fleet" {
			t.Fatalf("alias %q -> found=%v err=%v", alias, found, err)
		}
	}
}

func TestGroupHelpSubcommandPrintsHelp(t *testing.T) {
	for args, want := range map[string]string{"provider help": "Lists configured provider instances", "machine help list": "List development machines"} {
		stdout, _, err := execute(t, strings.Fields(args)...)
		if err != nil || !strings.Contains(stdout, want) {
			t.Fatalf("%s: err=%v stdout=%.200q", args, err, stdout)
		}
	}
}

func TestExecuteContextEmitsStructuredJSONEnvelopeForCommandErrors(t *testing.T) {
	t.Run("fs read nonexistent machine emits single JSON envelope", func(t *testing.T) {
		f := newFakeForged(t)
		reason := "SW_MACHINE_NOT_FOUND"
		hint := "Run sw fleet to inspect available machines."
		f.failure = &contract.ErrorDetail{
			Code:    contract.ErrorCodeFailed,
			Reason:  &reason,
			Message: "local lists no machine nonexistent-machine",
			Hint:    &hint,
		}
		var stdout, stderr bytes.Buffer
		root := NewRootCommand(Dependencies{
			Out:          &stdout,
			ErrOut:       &stderr,
			DaemonSocket: f.socket,
			IntentDir:    f.intents,
			LoadConfig: func(config.Options) (config.Config, error) {
				return config.Config{Fleet: config.Fleet{LocalName: "local"}}, nil
			},
		})
		err := ExecuteContext(t.Context(), root, []string{"-o", "json", "--non-interactive", "fs", "read", "nonexistent-machine", "/tmp/x"})
		if err == nil || clierror.ExitCode(err) == 0 {
			t.Fatalf("expected non-zero failure, got err=%v exit=%d", err, clierror.ExitCode(err))
		}
		decoder := json.NewDecoder(&stdout)
		var env structuredErrorResponse
		if decErr := decoder.Decode(&env); decErr != nil {
			t.Fatalf("invalid JSON error envelope: %v\nstdout=%q", decErr, stdout.String())
		}
		if decErr := decoder.Decode(&env); !errors.Is(decErr, io.EOF) {
			t.Fatalf("expected exactly one JSON document, extra output: %v", decErr)
		}
		if env.ContractVersion != contract.ContractVersionV9 {
			t.Fatalf("contract_version = %d, want %d", env.ContractVersion, contract.ContractVersionV9)
		}
		if env.Retryable {
			t.Fatalf("expected retryable=false for SW_MACHINE_NOT_FOUND, got true")
		}
		if env.Error.Reason == nil || *env.Error.Reason == "" {
			t.Fatalf("expected SW_* reason code, got %+v", env.Error)
		}
		if env.Error.Message == "" {
			t.Fatalf("expected non-empty error message, got %+v", env.Error)
		}
	})

	t.Run("command that already calls printRefusal does not emit duplicate JSON", func(t *testing.T) {
		f := newFakeForged(t)
		var stdout bytes.Buffer
		root := NewRootCommand(Dependencies{
			Out:          &stdout,
			ErrOut:       io.Discard,
			DaemonSocket: f.socket,
			IntentDir:    f.intents,
			LoadConfig: func(config.Options) (config.Config, error) {
				return config.Config{Fleet: config.Fleet{LocalName: "local"}}, nil
			},
		})
		err := ExecuteContext(t.Context(), root, []string{"operation", "undo", "op_refused", "-o", "json"})
		if err == nil || errorCode(err) != "SW_UNDO_NO_COMPENSATION" {
			t.Fatalf("expected SW_UNDO_NO_COMPENSATION, got %v", err)
		}
		decoder := json.NewDecoder(&stdout)
		var env structuredErrorResponse
		if decErr := decoder.Decode(&env); decErr != nil {
			t.Fatalf("invalid JSON: %v\nraw=%s", decErr, stdout.String())
		}
		if decErr := decoder.Decode(&env); !errors.Is(decErr, io.EOF) {
			t.Fatalf("duplicate JSON document written: %v", decErr)
		}
		if env.Retryable {
			t.Fatalf("expected retryable=false for SW_UNDO_NO_COMPENSATION")
		}
	})

	t.Run("unknown command with -o json emits structured envelope and preserves hint", func(t *testing.T) {
		var stdout bytes.Buffer
		root := NewRootCommand(Dependencies{
			Out:        &stdout,
			ErrOut:     io.Discard,
			LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
		})
		err := ExecuteContext(t.Context(), root, []string{"-o", "json", "contexx", "list"})
		if err == nil || errorCode(err) != "SW_UNKNOWN_COMMAND" {
			t.Fatalf("expected SW_UNKNOWN_COMMAND, got %v", err)
		}
		var raw map[string]any
		if decErr := json.Unmarshal(stdout.Bytes(), &raw); decErr != nil {
			t.Fatalf("invalid JSON: %v\nstdout=%q", decErr, stdout.String())
		}
		if retryable, ok := raw["retryable"].(bool); !ok || retryable {
			t.Fatalf("expected retryable=false boolean in JSON, got %#v", raw["retryable"])
		}
	})

	t.Run("retryable errors set retryable true", func(t *testing.T) {
		unavailable := clierror.New("SW_DAEMON_UNAVAILABLE", "swd is not answering").
			WithOperation("op_retry_1").
			WithHint("Retry the same call.")
		resp := structuredError(unavailable)
		if !resp.Retryable || resp.Operation != "op_retry_1" || resp.Error.Reason == nil || *resp.Error.Reason != "SW_DAEMON_UNAVAILABLE" {
			t.Fatalf("unexpected retryable structuredError: %+v", resp)
		}
		if resp.Error.Hint == nil || !strings.Contains(*resp.Error.Hint, "Retry") {
			t.Fatalf("expected hint in structuredError, got %+v", resp.Error)
		}

		refused := (&daemonRefusal{
			detail:    contract.ErrorDetail{Code: contract.ErrorCodeAuthorityUnavailable, Message: "restarting"},
			retryable: true,
		}).asCLIError()
		refusedResp := structuredError(refused)
		if !refusedResp.Retryable {
			t.Fatalf("expected retryable=true for retryable daemonRefusal, got %+v", refusedResp)
		}
	})

	t.Run("quiet mode writes zero bytes to stdout on error", func(t *testing.T) {
		var stdout bytes.Buffer
		root := NewRootCommand(Dependencies{
			Out:        &stdout,
			ErrOut:     io.Discard,
			LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
		})
		err := ExecuteContext(t.Context(), root, []string{"-q", "contexx"})
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("quiet mode leaked stdout=%q err=%v", stdout.String(), err)
		}
	})
}
