package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestYAMLOutputParityWithJSON(t *testing.T) {
	type jsonOnlyStruct struct {
		PlanID          string  `json:"plan_id"`
		ContractVersion int     `json:"contract_version"`
		CanSleep        bool    `json:"can_sleep"`
		OptionalNil     *string `json:"optional_nil,omitempty"`
		OptionalEmpty   string  `json:"optional_empty,omitempty"`
		StringifiedBool string  `json:"stringified_bool"`
		StringifiedNum  string  `json:"stringified_num"`
		BigInt          int64   `json:"big_int"`
	}
	sample := jsonOnlyStruct{
		PlanID:          "plan_123",
		ContractVersion: 9,
		CanSleep:        true,
		StringifiedBool: "true",
		StringifiedNum:  "12345",
		BigInt:          1733260000123456,
	}

	var yamlBuf, jsonBuf bytes.Buffer
	if err := encodeOutput(&yamlBuf, output.YAML, sample); err != nil {
		t.Fatalf("encodeOutput YAML failed: %v", err)
	}
	if err := encodeOutput(&jsonBuf, output.JSON, sample); err != nil {
		t.Fatalf("encodeOutput JSON failed: %v", err)
	}

	yamlText := yamlBuf.String()
	for _, wantKey := range []string{"plan_id: plan_123", "contract_version: 9", "can_sleep: true", "big_int: 1733260000123456"} {
		if !strings.Contains(yamlText, wantKey) {
			t.Fatalf("YAML missing exact JSON key %q:\n%s", wantKey, yamlText)
		}
	}
	for _, forbidden := range []string{"planid", "contractversion", "cansleep", "optional_nil", "optional_empty", "null"} {
		if strings.Contains(yamlText, forbidden) {
			t.Fatalf("YAML leaked Go field name or omitted field %q:\n%s", forbidden, yamlText)
		}
	}

	var fromYAML, fromJSON map[string]any
	if err := yaml.Unmarshal(yamlBuf.Bytes(), &fromYAML); err != nil {
		t.Fatalf("invalid YAML output: %v\n%s", err, yamlText)
	}
	if err := json.Unmarshal(jsonBuf.Bytes(), &fromJSON); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if fromYAML["stringified_bool"] != "true" || fromYAML["stringified_num"] != "12345" {
		t.Fatalf("YAML did not preserve string scalar types: %+v", fromYAML)
	}
	if len(fromYAML) != len(fromJSON) {
		t.Fatalf("YAML key count %d != JSON key count %d\nYAML:\n%s\nJSON:\n%s", len(fromYAML), len(fromJSON), yamlText, jsonBuf.String())
	}

	// Verify contract.Operation (which only has json tags) produces snake_case YAML without null omitempty fields.
	op := contract.Operation{
		ContractVersion: contract.ContractVersionV9,
		ID:              "op_01TEST",
		Capability:      capability.MachineStartV1,
		State:           contract.OperationStateSucceeded,
	}
	var opYAML bytes.Buffer
	if err := encodeOutput(&opYAML, output.YAML, op); err != nil {
		t.Fatalf("encodeOutput Operation YAML failed: %v", err)
	}
	if !strings.Contains(opYAML.String(), "contract_version: 9") ||
		strings.Contains(opYAML.String(), "contractversion") ||
		strings.Contains(opYAML.String(), "result:") ||
		strings.Contains(opYAML.String(), "arguments:") ||
		strings.Contains(opYAML.String(), "null") {
		t.Fatalf("Operation YAML parity failed:\n%s", opYAML.String())
	}
}

func TestQuietOutputConsistencyAndZeroLeakOnErrors(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
	}
	f.views["machines"] = []map[string]any{
		{"source": "local", "current": map[string]any{
			"host": "local", "machine": "docker/app", "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": "app", "provider": "docker", "state": "running", "sw_version": "v1.0.0"},
		}},
	}

	successCases := [][]string{
		{"-q"},
		{"--output", "quiet"},
		{"fleet", "-q"},
		{"fleet", "--output", "quiet"},
		{"doctor", "-q"},
		{"doctor", "--output", "quiet"},
		{"status", "-q"},
		{"status", "--output", "quiet"},
	}
	for _, args := range successCases {
		stdout, _, err := f.run(nil, args...)
		if err != nil {
			t.Fatalf("%v failed: %v", args, err)
		}
		if len(stdout) != 0 {
			t.Fatalf("%v leaked %d bytes to stdout: %q", args, len(stdout), stdout)
		}
	}

	// machine list -q / --output quiet against a daemon with checked host coverage.
	ff := newFakeForged(t)
	for _, args := range [][]string{{"machine", "list", "-q"}, {"machine", "list", "--output", "quiet"}} {
		stdout, _, err := ff.run(t, args...)
		if err != nil {
			t.Fatalf("%v failed: %v", args, err)
		}
		if len(stdout) != 0 {
			t.Fatalf("%v leaked %d bytes to stdout: %q", args, len(stdout), stdout)
		}
	}

	// Quiet error paths must NOT leak JSON to stdout. Their reads still retry against the
	// dead socket, without sitting out the backoff.
	shortenSafeReadBackoffForTest(t, time.Millisecond)
	deadDir := t.TempDir()
	deadSock := filepath.Join(deadDir, "dead.sock")
	if err := os.WriteFile(deadSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	errorCases := [][]string{
		{"status", "-q"},
		{"status", "--output", "quiet"},
		{"fleet", "wake", "app", "-q"},
		{"down", "app", "--destroy", "--non-interactive", "-q"},
	}
	for _, args := range errorCases {
		var out, errBuf bytes.Buffer
		cmd := NewRootCommand(Dependencies{
			Out:          &out,
			ErrOut:       &errBuf,
			DaemonSocket: deadSock,
			IntentDir:    filepath.Join(deadDir, "intents"),
			StartupArgs:  args,
		})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Fatalf("%v against dead socket unexpectedly succeeded", args)
		}
		if out.Len() != 0 {
			t.Fatalf("%v leaked JSON/text to stdout on quiet error path: %q", args, out.String())
		}
	}
}

func TestRenderOperationExitsNonZeroOnFailedOperation(t *testing.T) {
	msg := "port 8080 already bound"
	reason := "SW_FORWARD_PORT_BUSY"
	failedOp := contract.Operation{
		ID:         "op_01FAIL",
		Capability: capability.MachineForwardV1,
		State:      contract.OperationStateFailed,
		Result: &map[string]any{
			"error": map[string]any{
				"code":    "failed",
				"reason":  reason,
				"message": msg,
			},
		},
	}

	for _, format := range []output.Format{output.Table, output.JSON, output.YAML, output.Quiet} {
		var out bytes.Buffer
		cmd := &cobra.Command{Use: "open"}
		cmd.SetOut(&out)
		err := renderOperation(cmd, &globalOptions{format: format}, failedOp)
		if err == nil {
			t.Fatalf("renderOperation(format=%s) on failed op exited 0", format)
		}
		if errorCode(err) != reason {
			t.Fatalf("renderOperation(format=%s) got error %v (code=%q), want %s", format, err, errorCode(err), reason)
		}
		if format == output.Quiet && out.Len() != 0 {
			t.Fatalf("renderOperation(quiet) leaked stdout: %q", out.String())
		}
	}

	// Succeeded Operation still returns nil.
	var okOut bytes.Buffer
	okCmd := &cobra.Command{Use: "open"}
	okCmd.SetOut(&okOut)
	if err := renderOperation(okCmd, &globalOptions{format: output.Table}, contract.Operation{
		ID: "op_01OK", Capability: capability.MachineForwardV1, State: contract.OperationStateSucceeded,
	}); err != nil {
		t.Fatalf("renderOperation on succeeded op failed: %v", err)
	}
}

func TestStaticRootCommandsSkipRegistryProbe(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-static-skip-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var regCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		regCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"cursor": "c1", "rows": []any{}})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	skipCases := [][]string{
		{"--version"},
		{"--help"},
		{"-h"},
		{"help"},
		{"help", "status"},
		{"help", "up"},
		{"completion", "bash"},
		{"completion", "zsh"},
	}
	for _, args := range skipCases {
		regCalls.Store(0)
		_ = NewRootCommand(Dependencies{
			DaemonSocket:      sock,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(dir, "cache.json"),
			StartupArgs:       args,
		})
		if regCalls.Load() != 0 {
			t.Fatalf("static invocation %v hit /v1/views/registry %d time(s); expected 0", args, regCalls.Load())
		}
	}

	// Dynamic unknown command still probes registry.
	regCalls.Store(0)
	_ = NewRootCommand(Dependencies{
		DaemonSocket:      sock,
		MountRegistry:     true,
		RegistryCachePath: filepath.Join(dir, "cache-dyn.json"),
		StartupArgs:       []string{"puca"},
	})
	if regCalls.Load() == 0 {
		t.Fatalf("dynamic command 'puca' should still probe /v1/views/registry")
	}
}

func TestDownDestroyNonInteractiveFailsBeforeGitObserve(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "boat", "current": map[string]any{
			"host": "local", "machine": "boat/demo", "provider_instance": "boat", "observed": "running",
			"fleet": map[string]any{"name": "demo", "provider": "boat", "state": "running"},
		}},
	}
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{"instance": "boat", "kind": "boat", "health": "ok"}},
	}

	_, _, err := f.run(nil, "--non-interactive", "down", "demo", "--destroy")
	if errorCode(err) != "SW_CONFIRMATION_REQUIRED" {
		t.Fatalf("expected SW_CONFIRMATION_REQUIRED, got %v (code=%q)", err, errorCode(err))
	}
	for _, sub := range f.submitted {
		if sub.Capability == capability.WorkspaceGitObserveV1 || sub.Capability == capability.MachineDeleteV1 {
			t.Fatalf("down --destroy --non-interactive without --yes must fail before submitting %s", sub.Capability)
		}
	}
}

func TestIngressStatusRendersPinsMuxAndConflictsWhenNotServing(t *testing.T) {
	var out bytes.Buffer
	res := ingressObserved{
		Serving:     false,
		MuxConflict: "127.0.0.1:7480 already bound by another process",
		Conflicts: []ingressPortConflict{
			{Port: 5000, Error: "address already in use"},
		},
		Pins: []ingressPortPin{
			{Port: 5000, Machine: "docker/app", MachineGeneration: "gen_1", Stale: true},
		},
	}
	if err := renderIngressStatus(&out, res); err != nil {
		t.Fatalf("renderIngressStatus failed: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"Local ingress proxy: not serving",
		"Mux port:",
		"127.0.0.1:7480 already bound by another process",
		"Port conflicts:",
		":5000",
		"address already in use",
		"Bare localhost pins:",
		"http://localhost:5000/",
		"docker/app",
		"STALE",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("ingress status (not serving) missing %q:\n%s", want, text)
		}
	}
}

func TestLogsFollowReconnectsOnTransientDaemonRestartEOF(t *testing.T) {
	shortenLogsReconnectBackoffForTest(t)
	dir, err := os.MkdirTemp("/tmp", "sw-logs-eof-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var queries []string
	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/output/{machine}", func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		switch n {
		case 1:
			// Connection 1 delivers line 1 + cursor, then closes cleanly (daemon restart EOF).
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, `{"kind":"line","component":"api","message":"before-restart"}`+"\n")
			_, _ = io.WriteString(w, `{"kind":"cursor","cursors":{"api":{"id":"7","offset":15}}}`+"\n")
		case 2:
			// Connection 2 returns clean EOF with 0 frames (simulates mid-restart drop).
			w.Header().Set("Content-Type", "application/x-ndjson")
		default:
			// Connection 3 delivers line 2 after daemon is back, then stops cleanly via error frame.
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, `{"kind":"line","component":"api","message":"after-restart"}`+"\n")
			_, _ = io.WriteString(w, `{"kind":"error","error":{"code":"failed","reason":"SW_OUTPUT_STOPPED","message":"stopped"}}`+"\n")
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var out, errBuf bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out:          &out,
		ErrOut:       &errBuf,
		DaemonSocket: sock,
		IntentDir:    filepath.Join(dir, "intents"),
		StartupArgs:  []string{"logs", "app", "api", "--follow"},
	})
	cmd.SetArgs([]string{"logs", "app", "api", "--follow"})
	runErr := cmd.Execute()
	if errorCode(runErr) != "SW_OUTPUT_STOPPED" {
		t.Fatalf("expected SW_OUTPUT_STOPPED after reconnect, got %v", runErr)
	}
	if !strings.Contains(out.String(), "before-restart") || !strings.Contains(out.String(), "after-restart") {
		t.Fatalf("expected lines from before and after daemon restart EOF, got:\n%s", out.String())
	}
	mu.Lock()
	gotQueries := append([]string(nil), queries...)
	mu.Unlock()
	if len(gotQueries) < 3 {
		t.Fatalf("expected >= 3 stream connections across restart EOF, got %d (%v)", len(gotQueries), gotQueries)
	}
	if !strings.Contains(gotQueries[2], "cursor=") || !strings.Contains(gotQueries[2], "15") {
		t.Fatalf("reconnected stream did not resume from cursor: %s", gotQueries[2])
	}

	// Verify read-only logs disconnect never prints write/Intent-key hint.
	deadSock := filepath.Join(dir, "dead.sock")
	if err := os.WriteFile(deadSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadClient := newDaemonClient(deadSock)
	deadClient.retry = 50 * time.Millisecond
	_, deadErr := deadClient.output(t.Context(), "app", nil, false, func(contract.OutputFrame) error { return nil })
	var typed *clierror.Error
	if !errors.As(deadErr, &typed) || strings.Contains(typed.Hint, "--key") || strings.Contains(typed.Hint, "Intent key") {
		t.Fatalf("logs read error must not emit write/Intent-key hint, got: %v (hint=%q)", deadErr, func() string {
			if typed != nil {
				return typed.Hint
			}
			return ""
		}())
	}
}

func TestEncodeYAMLQuotesYAML11AmbiguousScalars(t *testing.T) {
	payload := []map[string]any{
		{"name": "yes", "branch": "no"},
		{"name": "on", "branch": "off"},
		{"name": "y", "branch": "n"},
		{"name": "true", "branch": "false"},
		{"name": "12:30", "branch": "0755"},
		{"name": "plain-name", "branch": "main"},
	}

	var viaEncodeOutput bytes.Buffer
	if err := encodeOutput(&viaEncodeOutput, output.YAML, payload); err != nil {
		t.Fatalf("encodeOutput yaml: %v", err)
	}
	var viaOutputEncode bytes.Buffer
	if err := output.Encode(&viaOutputEncode, output.YAML, payload); err != nil {
		t.Fatalf("output.Encode yaml: %v", err)
	}

	for label, rendered := range map[string]string{
		"encodeOutput":  viaEncodeOutput.String(),
		"output.Encode": viaOutputEncode.String(),
	} {
		for _, wantQuoted := range []string{`"yes"`, `"no"`, `"on"`, `"off"`, `"y"`, `"n"`, `"true"`, `"false"`, `"12:30"`, `"0755"`} {
			if !strings.Contains(rendered, wantQuoted) {
				t.Fatalf("%s did not quote YAML 1.1 scalar %s:\n%s", label, wantQuoted, rendered)
			}
		}
		if strings.Contains(rendered, `"plain-name"`) {
			t.Fatalf("%s unnecessarily quoted plain string:\n%s", label, rendered)
		}
	}
}
