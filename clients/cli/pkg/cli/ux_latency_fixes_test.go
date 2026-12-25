package cli

import (
	"bytes"
	"context"
	"encoding/base64"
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
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
)

func TestFollowFromBoundedBackoffAndContextCheck(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-follow-backoff-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var streamCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		n := streamCalls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		if n >= 3 {
			_, _ = io.WriteString(w, "id: c3\nevent: settled\ndata: {\"kind\":\"settled\"}\n\n")
			return
		}
		// Resnapshot frame causes stream() to return err == nil while op is still running.
		_, _ = io.WriteString(w, "event: resnapshot\ndata: {\"cursor\":\"\"}\n\n")
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		state := contract.OperationStateRunning
		if streamCalls.Load() >= 3 {
			state = contract.OperationStateSucceeded
		}
		_ = json.NewEncoder(w).Encode(contract.Operation{
			ID:         r.PathValue("id"),
			Capability: capability.MachineStartV1,
			State:      state,
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(sock)
	start := time.Now()
	op, err := client.follow(t.Context(), "op_backoff", "dmn_1", nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("follow failed: %v", err)
	}
	if op.State != contract.OperationStateSucceeded {
		t.Fatalf("got state=%s, want succeeded", op.State)
	}
	// Two resnapshots should incur 50ms + 100ms backoff (~150ms), proving no tight spin.
	if elapsed < 100*time.Millisecond {
		t.Fatalf("expected bounded backoff >= 100ms across 2 resnapshots, got %v", elapsed)
	}

	// Pre-cancelled context must return immediately without dialing stream.
	cancelledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	before := streamCalls.Load()
	if _, err := client.follow(cancelledCtx, "op_backoff", "dmn_1", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if streamCalls.Load() != before {
		t.Fatalf("cancelled context must not open a new stream")
	}
}

func TestSafeReadAutoRetryAndTailoredUnavailableHint(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-read-retry-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var getAttempts atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/machines", func(w http.ResponseWriter, r *http.Request) {
		n := getAttempts.Add(1)
		if n < 3 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"contract_version":9,"error":{"code":"authority-unavailable","reason":"SW_DAEMON_RESTARTING","message":"restarting","retryable":true,"retry_after_ms":10}}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor": "c1", "coverage": []any{}, "rows": []any{}, "omissions": map[string]any{},
		})
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"contract_version":9,"error":{"code":"authority-unavailable","reason":"SW_DAEMON_RESTARTING","message":"restarting","retryable":true,"retry_after_ms":10}}`)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(sock)
	if _, err := client.view(t.Context(), "machines"); err != nil {
		t.Fatalf("safe GET read should auto-retry transient refusal, got: %v", err)
	}
	if getAttempts.Load() != 3 {
		t.Fatalf("expected 3 attempts on GET, got %d", getAttempts.Load())
	}

	// Non-GET write refusal must NOT auto-retry inside do(), and exposes retryable kernel.Error.
	_, err = client.do(t.Context(), http.MethodPost, "/v1/intents", []byte(`{}`), nil)
	var refused *daemonRefusal
	if !errors.As(err, &refused) {
		t.Fatalf("expected *daemonRefusal, got %v", err)
	}
	kErr := refused.asKernelError()
	if !kErr.Retryable || kErr.RetryAfterMs != 10 {
		t.Fatalf("expected Retryable=true RetryAfterMs=10 on kernel.Error, got %+v", kErr)
	}

	// Tailored daemonUnavailableHint: GET must NOT mention --key or MCP; POST keeps it.
	deadSock := filepath.Join(dir, "dead.sock")
	if err := os.WriteFile(deadSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deadClient := newDaemonClient(deadSock)
	readErr := deadClient.unreachableForMethod(http.MethodGet, errors.New("connection refused"))
	var readCLI *clierror.Error
	if !errors.As(readErr, &readCLI) {
		t.Fatalf("expected clierror, got %v", readErr)
	}
	if strings.Contains(readCLI.Hint, "--key") || strings.Contains(readCLI.Hint, "MCP") {
		t.Fatalf("GET unavailable hint must not mention --key or MCP: %q", readCLI.Hint)
	}
	if !strings.Contains(readCLI.Hint, "sw daemon status") {
		t.Fatalf("GET unavailable hint should mention sw daemon status: %q", readCLI.Hint)
	}
	writeErr := deadClient.unreachableForMethod(http.MethodPost, errors.New("connection refused"))
	var writeCLI *clierror.Error
	if !errors.As(writeErr, &writeCLI) || !strings.Contains(writeCLI.Hint, "--key") {
		t.Fatalf("POST unavailable hint should mention --key: %v", writeErr)
	}
}

func TestQuietSuppressesOutputOnCoreCommandsAndFormatCostBannerDefault(t *testing.T) {
	if got := formatCostBanner("docker", 0, ""); !strings.Contains(got, "stop: sw down") || strings.Contains(got, "forge") {
		t.Fatalf("formatCostBanner default CLI name = %q, want sw", got)
	}

	// 1. init -q
	initDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(initDir, "go.mod"), []byte("module example.com/q\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	initCmd := NewRootCommand(Dependencies{Out: &out, ErrOut: &errBuf})
	initCmd.SetArgs([]string{"init", "--dir", initDir, "--mcp=false", "-q"})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init -q failed: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("init -q must suppress stdout, got %q", out.String())
	}

	// 2. status -q, up -q, up --plan -q, down -q, open -q
	f := startTwelveVerbFakeDaemon(t)
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
	}
	f.views["machines"] = []map[string]any{
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": "docker/demo", "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": "demo", "provider": "docker", "state": "running"},
		}},
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"status -q", []string{"status", "-q"}},
		{"up --plan -q", []string{"up", "--dir", initDir, "--plan", "-q"}},
		{"up -q", []string{"up", "--dir", initDir, "-q"}},
		{"down -q", []string{"down", "demo", "-q"}},
		{"open -q", []string{"open", "3000", "--machine", "demo", "-q"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := f.run(nil, tc.args...)
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			if stdout != "" {
				t.Fatalf("%s must suppress stdout, got %q", tc.name, stdout)
			}
		})
	}
}

func TestAuthorityCachedAcrossMultiStepSubmitsAndInvalidatedOnError(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-auth-cache-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var daemonCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
		n := daemonCalls.Add(1)
		id := "dmn_01J00000000000000000000001"
		if n > 1 {
			id = "dmn_01J00000000000000000000002"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"arguments": map[string]string{"daemon": id},
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(sock)
	a1, err := client.authority(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a2, err := client.authority(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if a1 != a2 || daemonCalls.Load() != 1 {
		t.Fatalf("expected cached authority with 1 GET /v1/daemon call, got calls=%d a1=%q a2=%q", daemonCalls.Load(), a1, a2)
	}
	// Invalidation (e.g. after reconnect/error) fetches fresh authority.
	client.invalidateAuthority()
	a3, err := client.authority(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if a3 == a1 || daemonCalls.Load() != 2 {
		t.Fatalf("expected invalidated authority refresh, got calls=%d a3=%q", daemonCalls.Load(), a3)
	}
}

func TestStaticCommandSkipsRegistryDialAndConcurrentSchemaFetch(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-reg-skip-")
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
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	schemaBarrier := make(chan struct{})
	var closeSchemaBarrier sync.Once

	schema1 := map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string"}}}
	schema2 := map[string]any{"type": "object", "properties": map[string]any{"b": map[string]any{"type": "string"}}}
	schema3 := map[string]any{"type": "object", "properties": map[string]any{"c": map[string]any{"type": "string"}}}
	d1, _ := kernel.DigestOf(schema1)
	d2, _ := kernel.DigestOf(schema2)
	d3, _ := kernel.DigestOf(schema3)
	schemas := map[string]map[string]any{string(d1): schema1, string(d2): schema2, string(d3): schema3}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		regCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor": "c1",
			"rows": []map[string]any{
				{"capability": "acme.one.v1", "summary": "one", "effect": "repeatable_read", "schema_in": string(d1), "cli": map[string]any{"path": []string{"ext-one"}}},
				{"capability": "acme.two.v1", "summary": "two", "effect": "repeatable_read", "schema_in": string(d2), "cli": map[string]any{"path": []string{"ext-two"}}},
				{"capability": "acme.three.v1", "summary": "three", "effect": "repeatable_read", "schema_in": string(d3), "cli": map[string]any{"path": []string{"ext-three"}}},
			},
		})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur >= 2 {
			closeSchemaBarrier.Do(func() { close(schemaBarrier) })
		}
		select {
		case <-schemaBarrier:
		case <-r.Context().Done():
		}
		inFlight.Add(-1)
		d := r.PathValue("digest")
		_ = json.NewEncoder(w).Encode(map[string]any{"digest": d, "schema": schemas[d]})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Built-in static command skips registry dial completely.
	_ = NewRootCommand(Dependencies{
		DaemonSocket:      sock,
		MountRegistry:     true,
		RegistryCachePath: filepath.Join(dir, "cache-skip.json"),
		StartupArgs:       []string{"status"},
	})
	if regCalls.Load() != 0 {
		t.Fatalf("static command 'status' must skip mountRegistryCommands dial, got %d calls", regCalls.Load())
	}

	// 2. Dynamic extension command mounts registry and fetches schemas concurrently.
	rootExt := NewRootCommand(Dependencies{
		DaemonSocket:      sock,
		MountRegistry:     true,
		RegistryCachePath: filepath.Join(dir, "cache-ext.json"),
		StartupArgs:       []string{"ext-one"},
	})
	if regCalls.Load() == 0 {
		t.Fatalf("dynamic command must mount registry commands")
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent schema fetches (maxInFlight >= 2), got %d", maxInFlight.Load())
	}
	if findDirectChild(rootExt, "ext-one") == nil || findDirectChild(rootExt, "ext-three") == nil {
		t.Fatalf("expected dynamic extension commands mounted")
	}
}

func TestStatusAndDoctorParallelizeAndSurfaceWarnings(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-parallel-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var statusInFlight, statusMax atomic.Int32
	var barrierMu sync.Mutex
	barrierTarget := int32(3)
	barrierCh := make(chan struct{})
	barrierClosed := false
	resetBarrier := func(target int32) {
		barrierMu.Lock()
		barrierTarget = target
		barrierCh = make(chan struct{})
		barrierClosed = false
		barrierMu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/{name}", func(w http.ResponseWriter, r *http.Request) {
		cur := statusInFlight.Add(1)
		for {
			prev := statusMax.Load()
			if cur <= prev || statusMax.CompareAndSwap(prev, cur) {
				break
			}
		}
		barrierMu.Lock()
		ch := barrierCh
		if cur >= barrierTarget && !barrierClosed {
			barrierClosed = true
			close(barrierCh)
		}
		barrierMu.Unlock()
		select {
		case <-ch:
		case <-r.Context().Done():
		}
		statusInFlight.Add(-1)

		name := r.PathValue("name")
		switch name {
		case "peers", "aws":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"contract_version":9,"error":{"code":"failed","reason":"SW_SUBSYSTEM_ERR","message":"subsystem down"}}`)
			return
		case "machines", "hosts", "ownership", "providers", "conditions", "claims", "readiness":
			_ = json.NewEncoder(w).Encode(map[string]any{"cursor": "c1", "coverage": []any{}, "rows": []any{}, "omissions": map[string]any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"contract_version":9,"error":{"code":"failed","reason":"SW_VIEW_UNKNOWN","message":"unknown view"}}`)
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	access := daemonAccess{client: newDaemonClient(sock), contextName: "default"}
	report, err := collectStatusReport(t.Context(), access, false, false)
	if err != nil {
		t.Fatalf("collectStatusReport failed: %v", err)
	}
	if statusMax.Load() < 3 {
		t.Fatalf("expected parallel status view RPCs (max in-flight >= 3), got %d", statusMax.Load())
	}
	if len(report.Warnings) == 0 || !strings.Contains(strings.Join(report.Warnings, ";"), "peers") {
		t.Fatalf("expected peers error surfaced in Warnings, got %v", report.Warnings)
	}

	// Render empty workspaces + nominal vs elevated HostPressure + warnings.
	report.HostPressure = &hostPressure{Band: "cool", CPULoadRatio: 0.12, MemAvailableMiB: 8192, ActiveHeavyJobs: 0}
	var nominalOut bytes.Buffer
	cmd := &cobra.Command{Use: "sw"}
	cmd.SetOut(&nominalOut)
	if err := renderStatusReport(cmd, &globalOptions{format: output.Table}, report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(nominalOut.String(), "cpu_load=") {
		t.Fatalf("nominal HostPressure should be collapsed by default:\n%s", nominalOut.String())
	}
	if !strings.Contains(nominalOut.String(), "Workspaces: none (run 'sw up'") || !strings.Contains(nominalOut.String(), "warning:") {
		t.Fatalf("status output missing empty-state guidance or warning:\n%s", nominalOut.String())
	}

	var verboseOut bytes.Buffer
	cmd.SetOut(&verboseOut)
	if err := renderStatusReport(cmd, &globalOptions{format: output.Table, verbose: true}, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(verboseOut.String(), "cpu_load=0.12") {
		t.Fatalf("--verbose should expand nominal HostPressure:\n%s", verboseOut.String())
	}

	report.HostPressure.Band = "saturated"
	var elevatedOut bytes.Buffer
	cmd.SetOut(&elevatedOut)
	if err := renderStatusReport(cmd, &globalOptions{format: output.Table}, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(elevatedOut.String(), "cpu_load=0.12") {
		t.Fatalf("saturated HostPressure should auto-expand:\n%s", elevatedOut.String())
	}

	// Doctor parallelization + warnings surfacing.
	statusMax.Store(0)
	resetBarrier(2)
	docRes, err := collectDaemonDoctor(t.Context(), access, "local", "v1.0.0", role.Host)
	if err != nil {
		t.Fatalf("collectDaemonDoctor failed: %v", err)
	}
	if statusMax.Load() < 2 {
		t.Fatalf("expected parallel doctor RPCs (max in-flight >= 2), got %d", statusMax.Load())
	}
	if len(docRes.Warnings) == 0 || !strings.Contains(strings.Join(docRes.Warnings, ";"), "aws") {
		t.Fatalf("expected aws error surfaced in doctor warnings, got %v", docRes.Warnings)
	}
}

type blockingReader struct{ unblock chan struct{} }

func (b blockingReader) Read(p []byte) (int, error) {
	<-b.unblock
	return 0, io.EOF
}

func TestAttachTerminalTTYExitsImmediatelyOnSawExit(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-term-fast-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/terminal/{op}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		out := base64.StdEncoding.EncodeToString([]byte("bye\n"))
		exitCode := 0
		_ = json.NewEncoder(w).Encode(contract.TerminalFrame{Kind: contract.TerminalFrameKindStdout, DataBase64: &out})
		_ = json.NewEncoder(w).Encode(contract.TerminalFrame{Kind: contract.TerminalFrameKindExit, Status: &exitCode})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	blocker := blockingReader{unblock: make(chan struct{})}
	defer close(blocker.unblock)

	client := newDaemonClient(sock)
	var stdout, stderr bytes.Buffer
	start := time.Now()
	code, attached, err := client.attachTerminal(t.Context(), "op_term_1", time.Minute, blocker, &stdout, &stderr, true)
	elapsed := time.Since(start)
	if err != nil || !attached || code != 0 {
		t.Fatalf("attachTerminal got code=%d attached=%v err=%v", code, attached, err)
	}
	// Must skip the 2-second stdinDone timeout once sawExit is true in TTY mode.
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("TTY attachTerminal blocked for %v after exit; expected immediate return", elapsed)
	}
}

func TestConfirmDestructiveAndRepromptLoops(t *testing.T) {
	t.Run("down --destroy and machine revert fail closed under --non-interactive without --yes", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "docker", "current": map[string]any{
				"host": "local", "machine": "docker/demo", "provider_instance": "docker", "observed": "running",
				"fleet": map[string]any{"name": "demo", "provider": "docker", "state": "running"},
			}},
		}
		if _, _, err := f.run(nil, "--non-interactive", "down", "demo", "--destroy", "--force"); err == nil || errorCode(err) != "SW_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_CONFIRMATION_REQUIRED on down --destroy --non-interactive, got %v", err)
		}

		f2 := startTwelveVerbFakeDaemon(t)
		f2.enableCapability(capabilityRevert)
		f2.opResult = map[string]any{"revert": map[string]any{"machine": "int-9054", "checkpoint": "op_1", "capture": "sha256:c", "started": false}}
		if _, _, err := f2.run(nil, "--non-interactive", "machine", "revert", "int-9054"); err == nil || errorCode(err) != "SW_CONFIRMATION_REQUIRED" {
			t.Fatalf("expected SW_CONFIRMATION_REQUIRED on machine revert --non-interactive, got %v", err)
		}
		if _, _, err := f2.run(nil, "machine", "revert", "int-9054", "--yes"); err != nil {
			t.Fatalf("machine revert --yes should proceed, got %v", err)
		}
	})

	t.Run("down --destroy interactive TTY re-prompts on typo and accepts yes", func(t *testing.T) {
		origOpen := openTerminal
		t.Cleanup(func() { openTerminal = origOpen })
		openTerminal = func() (io.ReadCloser, bool) {
			return io.NopCloser(strings.NewReader("maybe\ny\n")), true
		}

		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "docker", "current": map[string]any{
				"host": "local", "machine": "docker/demo", "provider_instance": "docker", "observed": "running",
				"fleet": map[string]any{"name": "demo", "provider": "docker", "state": "running"},
			}},
		}
		_, stderr, err := f.run(nil, "down", "demo", "--destroy", "--force")
		if err != nil {
			t.Fatalf("down --destroy with typo then y failed: %v\nstderr=%s", err, stderr)
		}
		if !strings.Contains(stderr, "unrecognized input") {
			t.Fatalf("expected re-prompt notice in stderr:\n%s", stderr)
		}
	})

	t.Run("askInTerminal prints Summary and loops on unrecognized input", func(t *testing.T) {
		origOpen := openTerminal
		t.Cleanup(func() { openTerminal = origOpen })
		openTerminal = func() (io.ReadCloser, bool) {
			return io.NopCloser(strings.NewReader("wat\ny\n")), true
		}

		dir, err := os.MkdirTemp("/tmp", "sw-ask-loop-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		sock := filepath.Join(dir, "swd.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}

		var gotReply string
		var mu sync.Mutex
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "c1",
				"rows": []map[string]any{{
					"operation":  "op_ask1",
					"answer_key": "attempt-1",
					"summary":    "Allow outbound access to api.example.com",
					"replies":    []string{"once", "reject"},
				}},
			})
		})
		mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "c1",
				"rows":   []map[string]any{{"capability": capability.KernelOperationAnswerV1, "schema_in": "sha256:abc"}},
			})
		})
		mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"arguments": map[string]string{"daemon": "dmn_1"}})
		})
		mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
			var in contract.Intent
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			gotReply, _ = in.Arguments["reply"].(string)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(contract.Operation{ID: "op_ask1", State: contract.OperationStateRunning})
		})
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		var stderr bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetContext(t.Context())
		cmd.SetErr(&stderr)
		client := newDaemonClient(sock)
		if err := askInTerminal(cmd, client, contract.Operation{ID: "op_ask1", Capability: "plan.apply.v1"}, "attempt-1"); err != nil {
			t.Fatalf("askInTerminal failed: %v", err)
		}
		if gotReply != "once" {
			t.Fatalf("got reply=%q, want once", gotReply)
		}
		if !strings.Contains(stderr.String(), "Allow outbound access to api.example.com") || !strings.Contains(stderr.String(), "unrecognized input") {
			t.Fatalf("expected summary and re-prompt in stderr:\n%s", stderr.String())
		}
	})

	t.Run("answerInteractionInTerminal re-prompts on typo", func(t *testing.T) {
		origOpen := openTerminal
		t.Cleanup(func() { openTerminal = origOpen })
		openTerminal = func() (io.ReadCloser, bool) {
			return io.NopCloser(strings.NewReader("typo\ny\n")), true
		}

		dir, err := os.MkdirTemp("/tmp", "sw-inter-loop-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		sock := filepath.Join(dir, "swd.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		var gotReply string
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "c1",
				"rows":   []map[string]any{{"capability": capability.KernelOperationAnswerV1, "schema_in": "sha256:abc"}},
			})
		})
		mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"arguments": map[string]string{"daemon": "dmn_1"}})
		})
		mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
			var in contract.Intent
			_ = json.NewDecoder(r.Body).Decode(&in)
			gotReply, _ = in.Arguments["reply"].(string)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(contract.Operation{ID: "op_int1", State: contract.OperationStateRunning})
		})
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		var stderr bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetContext(t.Context())
		cmd.SetErr(&stderr)
		err = answerInteractionInTerminal(cmd, newDaemonClient(sock), contract.Operation{ID: "op_int1", Capability: "acme.confirm.v1"}, "att-1", &contract.Interaction{
			Kind: contract.InteractionKindConfirm, Purpose: "Proceed with deploy",
		})
		if err != nil {
			t.Fatalf("answerInteractionInTerminal failed: %v", err)
		}
		if gotReply != "once" || !strings.Contains(stderr.String(), "unrecognized input") {
			t.Fatalf("got reply=%q stderr=%q", gotReply, stderr.String())
		}
	})

	t.Run("machine destroy allows retry on machine-name typo", func(t *testing.T) {
		guestHome := t.TempDir()
		f := startExecFakeDaemon(t)
		f.execHandler = runGuestProbeAgainstHome(t, guestHome, "")

		stdout, stderr, err := f.run("int-9055\nint-9054\n", "machine", "destroy", "int-9054")
		if err != nil {
			t.Fatalf("machine destroy retry after typo failed: %v\nstderr=%s", err, stderr)
		}
		if f.deleteCalls != 1 || !strings.Contains(stdout, "deleted int-9054") {
			t.Fatalf("expected deletion after retry, calls=%d stdout=%q", f.deleteCalls, stdout)
		}
		if !strings.Contains(stderr, "Name did not match") {
			t.Fatalf("expected retry prompt in stderr:\n%s", stderr)
		}
	})
}

func TestTwoStageCtrlCDetachAndCancel(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-ctrlc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var cancelCalls atomic.Int32
	streamOpened := make(chan struct{}, 2)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"arguments": map[string]string{"daemon": "dmn_1"}})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor": "c1",
			"rows":   []map[string]any{{"capability": kernel.CapabilityCancel, "schema_in": "sha256:cancel"}},
		})
	})
	mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"cursor": "c1", "rows": []any{}})
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case streamOpened <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Capability == kernel.CapabilityCancel {
			cancelCalls.Add(1)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(contract.Operation{ID: r.PathValue("id"), State: contract.OperationStateCancelled})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	origWindow := interruptCancelWindow
	origNotify := interruptSignalNotify
	t.Cleanup(func() {
		interruptCancelWindow = origWindow
		interruptSignalNotify = origNotify
	})
	interruptCancelWindow = 120 * time.Millisecond

	t.Run("first Ctrl-C detaches without cancelling", func(t *testing.T) {
		sigCh := make(chan os.Signal, 2)
		interruptSignalNotify = func() (<-chan os.Signal, func()) { return sigCh, func() {} }
		cancelCalls.Store(0)

		var stderr bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetErr(&stderr)

		go func() {
			<-streamOpened
			sigCh <- syscall.SIGINT
		}()

		_, err := followWithTwoStageInterrupt(t.Context(), cmd, newDaemonClient(sock), "op_bg_1", "dmn_1", nil, nil)
		if errorCode(err) != "SW_OPERATION_DETACHED" {
			t.Fatalf("expected SW_OPERATION_DETACHED, got %v", err)
		}
		if cancelCalls.Load() != 0 {
			t.Fatalf("first Ctrl-C must NOT cancel background operation, got %d cancels", cancelCalls.Load())
		}
		for _, want := range []string{"op_bg_1", "sw operation follow op_bg_1", "sw operation cancel op_bg_1", "press Ctrl-C again within 2s to cancel"} {
			if !strings.Contains(stderr.String(), want) {
				t.Fatalf("detach stderr missing %q:\n%s", want, stderr.String())
			}
		}
	})

	t.Run("second Ctrl-C within window sends kernel.operation.cancel.v1", func(t *testing.T) {
		sigCh := make(chan os.Signal, 2)
		interruptSignalNotify = func() (<-chan os.Signal, func()) { return sigCh, func() {} }
		cancelCalls.Store(0)

		detachNotice := make(chan struct{}, 1)
		var stderr bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetErr(&signalOnSubstringWriter{
			buf:       &stderr,
			substring: "press Ctrl-C again",
			ch:        detachNotice,
		})

		go func() {
			<-streamOpened
			sigCh <- syscall.SIGINT
			<-detachNotice
			sigCh <- syscall.SIGINT
		}()

		_, err := followWithTwoStageInterrupt(t.Context(), cmd, newDaemonClient(sock), "op_bg_2", "dmn_1", nil, nil)
		if errorCode(err) != "SW_OPERATION_CANCELLED" {
			t.Fatalf("expected SW_OPERATION_CANCELLED, got %v", err)
		}
		if cancelCalls.Load() != 1 {
			t.Fatalf("second Ctrl-C must send kernel.operation.cancel.v1, got %d cancels", cancelCalls.Load())
		}
	})
}

type signalOnSubstringWriter struct {
	mu        sync.Mutex
	buf       *bytes.Buffer
	substring string
	ch        chan struct{}
}

func (w *signalOnSubstringWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	matched := strings.Contains(w.buf.String(), w.substring)
	w.mu.Unlock()
	if matched {
		select {
		case w.ch <- struct{}{}:
		default:
		}
	}
	return n, err
}

func TestTTYProgressAndUpImpactFrameAndFuzzySuggestionsAndGroupedHelp(t *testing.T) {
	t.Run("TTY progress emits and clears phases on sw up and renders rich summary + URLs + Next", func(t *testing.T) {
		origTTY := isTTYWriter
		t.Cleanup(func() { isTTYWriter = origTTY })
		isTTYWriter = func(io.Writer) bool { return true }

		f := startTwelveVerbFakeDaemon(t)
		dir := t.TempDir()
		tomlText := "[workspace]\nname = \"impact\"\nsetup = \"echo hi\"\n\n[services.web]\nrun = \"node server.js\"\nport = 3000\n"
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "server.js"), []byte("ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		projMachine := inferProjectWorkspaceTarget(dir)
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
		}
		f.views["endpoints"] = []map[string]any{
			{"current": map[string]any{"machine": "docker/" + projMachine, "service": "web", "port": 3000, "protocol": "http"}},
		}

		stdout, stderr, err := f.run(nil, "up", "--dir", dir)
		if err != nil {
			t.Fatalf("up failed: %v", err)
		}
		if !strings.Contains(stderr, "\r\033[K[1/3]") || !strings.HasSuffix(stderr, "\r\033[K") {
			t.Fatalf("expected TTY progress phases cleared on completion, got stderr=%q", stderr)
		}
		for _, want := range []string{"Ready:", "docker", "$0.00/hr", "URLs:", "sw.localhost:3000", "Next:", "sw sh"} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("up summary missing %q:\n%s", want, stdout)
			}
		}
	})

	t.Run("fuzzy machine-name suggestions on SW_RESOURCE_UNKNOWN and SW_MACHINE_NOT_FOUND", func(t *testing.T) {
		view := machinesView{
			order: []string{"local"},
			rows: []viewMachine{
				{Source: "local", Host: "workstation", Machine: "firecracker/int-9313", Fleet: dashboard.FleetMachine{Name: "int-9313"}},
				{Source: "local", Host: "workstation", Machine: "firecracker/int-9315", Fleet: dashboard.FleetMachine{Name: "int-9315"}},
				{Source: "local", Host: "workstation", Machine: "firecracker/demo-api", Fleet: dashboard.FleetMachine{Name: "demo-api"}},
			},
		}
		_, err := view.resolve("int-9314", "", "workstation")
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_RESOURCE_UNKNOWN" {
			t.Fatalf("expected SW_RESOURCE_UNKNOWN, got %v", err)
		}
		if len(ce.Suggestions) == 0 || ce.Suggestions[0] != "int-9313" {
			t.Fatalf("expected fuzzy suggestions including int-9313, got %v", ce.Suggestions)
		}

		_, err = view.resolve("demo", "", "workstation")
		if !errors.As(err, &ce) || len(ce.Suggestions) == 0 || ce.Suggestions[0] != "demo-api" {
			t.Fatalf("expected prefix suggestion demo-api, got %v", err)
		}

		// machine destroy propagates suggestions onto SW_MACHINE_NOT_FOUND.
		f := startExecFakeDaemon(t)
		_, _, err = f.run("", "machine", "destroy", "int-9055", "--yes")
		if !errors.As(err, &ce) || ce.Code != "SW_MACHINE_NOT_FOUND" || len(ce.Suggestions) == 0 || ce.Suggestions[0] != "int-9054" {
			t.Fatalf("expected SW_MACHINE_NOT_FOUND suggesting int-9054, got err=%v", err)
		}
	})

	t.Run("machine create --help groups Core vs Provider & Advanced flags", func(t *testing.T) {
		var out bytes.Buffer
		root := NewRootCommand(Dependencies{Out: &out, ErrOut: &out})
		root.SetArgs([]string{"machine", "create", "--help"})
		if err := root.Execute(); err != nil {
			t.Fatalf("machine create --help failed: %v", err)
		}
		help := out.String()
		for _, want := range []string{"Core Flags:", "Provider & Advanced Flags:", "--instance", "--seed"} {
			if !strings.Contains(help, want) {
				t.Fatalf("machine create help missing %q:\n%s", want, help)
			}
		}
	})

	t.Run("dynamic command --help marks required schema properties", func(t *testing.T) {
		schema := map[string]any{
			"type":     "object",
			"required": []any{"target", "region", "config"},
			"properties": map[string]any{
				"target": map[string]any{"type": "string", "description": "Target name"},
				"region": map[string]any{"type": "string", "description": "Cloud region"},
				"config": map[string]any{"type": "object", "description": "Deploy config"},
			},
		}
		pos := []string{"target"}
		cmd := buildDynamicCommand("deploy", contract.CapabilityDescriptor{
			Capability: "acme.deploy.v1",
			Summary:    "Deploy service",
			Effect:     "idempotent_write",
			Cli:        &contract.CliHint{Positional: &pos},
		}, schema, &globalOptions{}, daemonPaths{})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"--help"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("dynamic help failed: %v", err)
		}
		help := out.String()
		for _, want := range []string{"Required: <target>, --region, --arg-config-json", "Cloud region [required]", "Deploy config (JSON) [required]"} {
			if !strings.Contains(help, want) {
				t.Fatalf("dynamic help missing %q:\n%s", want, help)
			}
		}
	})

	t.Run("actionable empty states in fleet and registry_render", func(t *testing.T) {
		var fleetOut bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetOut(&fleetOut)
		if err := renderFleet(cmd, &globalOptions{noColor: true}, dashboard.FleetSnapshot{}, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(fleetOut.String(), "sw daemon status") {
			t.Fatalf("expected actionable empty hosts guidance, got %q", fleetOut.String())
		}

		fleetOut.Reset()
		if err := renderFleet(cmd, &globalOptions{noColor: true}, dashboard.FleetSnapshot{
			Hosts: []dashboard.FleetHost{{Name: "local", Local: true}},
		}, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(fleetOut.String(), "sw up") || !strings.Contains(fleetOut.String(), "sw machine create") {
			t.Fatalf("expected actionable empty machines guidance, got %q", fleetOut.String())
		}

		var viewOut bytes.Buffer
		if err := renderViewRowsTable(&viewOut, true, nil, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(viewOut.String(), "--refresh") {
			t.Fatalf("expected actionable empty rows guidance, got %q", viewOut.String())
		}
	})
}

func TestFollowWriteSurfacesChildPlanAskAndOperationFollowCommand(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-child-ask-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	var answeredChild atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"arguments": map[string]string{"daemon": "dmn_1"}})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor": "c1",
			"rows":   []map[string]any{{"capability": capability.KernelOperationAnswerV1, "schema_in": "sha256:ans"}},
		})
	})
	mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, r *http.Request) {
		rows := []map[string]any{}
		if !answeredChild.Load() {
			rows = append(rows, map[string]any{
				"operation":  "op_child",
				"tree_root":  "op_parent",
				"action":     "machine.exec.v1",
				"summary":    "Approve child step",
				"answer_key": "att-child-1",
				"replies":    []string{"once", "reject"},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cursor": "c1", "rows": rows})
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		state := contract.OperationStateRunning
		if id == "op_child" && !answeredChild.Load() {
			state = contract.OperationStateWaiting
		}
		if id == "op_parent" && answeredChild.Load() {
			state = contract.OperationStateSucceeded
		}
		if id == "op_done" {
			state = contract.OperationStateSucceeded
		}
		_ = json.NewEncoder(w).Encode(contract.Operation{ID: id, Capability: "machine.revert.v1", State: state})
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if answeredChild.Load() {
			_, _ = io.WriteString(w, "id: c2\nevent: settled\ndata: {\"kind\":\"settled\"}\n\n")
			return
		}
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "op_child" {
			answeredChild.Store(true)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(contract.Operation{ID: r.PathValue("id"), State: contract.OperationStateRunning})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	origOpen := openTerminal
	t.Cleanup(func() { openTerminal = origOpen })
	openTerminal = func() (io.ReadCloser, bool) {
		return io.NopCloser(strings.NewReader("y\n")), true
	}

	var stderr bytes.Buffer
	cmd := &cobra.Command{Use: "sw"}
	cmd.SetContext(t.Context())
	cmd.SetErr(&stderr)
	access := daemonAccess{client: newDaemonClient(sock)}
	settled, err := followWrite(cmd, access, contract.Operation{ID: "op_parent", State: contract.OperationStateRunning}, "dmn_1", nil)
	if err != nil {
		t.Fatalf("followWrite with child ask failed: %v", err)
	}
	if !answeredChild.Load() || settled.State != contract.OperationStateSucceeded {
		t.Fatalf("expected child ask answered and parent succeeded, answered=%v state=%s", answeredChild.Load(), settled.State)
	}

	// Test `sw operation follow <id>` CLI subcommand.
	var followOut, followErr bytes.Buffer
	root := NewRootCommand(Dependencies{
		Out:          &followOut,
		ErrOut:       &followErr,
		DaemonSocket: sock,
		IntentDir:    filepath.Join(dir, "intents"),
	})
	root.SetArgs([]string{"operation", "follow", "op_done"})
	if err := root.Execute(); err != nil {
		t.Fatalf("operation follow op_done failed: %v", err)
	}
	if !strings.Contains(followOut.String(), "op_done") || !strings.Contains(followOut.String(), "succeeded") {
		t.Fatalf("unexpected operation follow stdout: %q", followOut.String())
	}
}
