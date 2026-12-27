package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func shortenDaemonTimeoutsForTest(t *testing.T, d time.Duration) {
	t.Helper()
	origDial := daemonDialTimeout
	origHeader := daemonResponseHeaderTimeout
	origReq := daemonRequestTimeout
	daemonDialTimeout = d
	daemonResponseHeaderTimeout = d
	daemonRequestTimeout = d
	t.Cleanup(func() {
		daemonDialTimeout = origDial
		daemonResponseHeaderTimeout = origHeader
		daemonRequestTimeout = origReq
	})
}

// shortenSafeReadBackoffForTest shortens the wait before each safe-read retry, so a test
// against a socket nobody answers still retries as many times but does not sit out the
// backoff.
func shortenSafeReadBackoffForTest(t *testing.T, d time.Duration) {
	t.Helper()
	orig := safeReadInitialBackoff
	safeReadInitialBackoff = d
	t.Cleanup(func() { safeReadInitialBackoff = orig })
}

func TestWedgedDaemonSocketFailsFastForReadCommands(t *testing.T) {
	shortenDaemonTimeoutsForTest(t, 150*time.Millisecond)
	// The wedged daemon accepts and never answers, so every case sits out the header or
	// request timeout; 50ms proves the same fast failure. The dial keeps 150ms, since the
	// dial is expected to succeed.
	daemonResponseHeaderTimeout, daemonRequestTimeout = 50*time.Millisecond, 50*time.Millisecond

	dir, err := os.MkdirTemp("/tmp", "sw-wedged-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var connsMu sync.Mutex
	var held []net.Conn
	stop := make(chan struct{})
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			// Accept and intentionally never write response headers (simulates SIGSTOP/wedged swd).
			connsMu.Lock()
			held = append(held, c)
			connsMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		close(stop)
		_ = ln.Close()
		connsMu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		connsMu.Unlock()
	})

	cases := [][]string{
		{"status"},
		{"doctor"},
		{"fleet"},
		{"provider", "list"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var out, errBuf bytes.Buffer
			cmd := NewRootCommand(Dependencies{
				Out:          &out,
				ErrOut:       &errBuf,
				DaemonSocket: sock,
				IntentDir:    filepath.Join(dir, "intents"),
				StartupArgs:  args,
			})
			cmd.SetArgs(args)
			start := time.Now()
			runErr := cmd.Execute()
			elapsed := time.Since(start)
			if runErr == nil {
				t.Fatalf("%v against wedged socket unexpectedly succeeded", args)
			}
			if errorCode(runErr) != "SW_DAEMON_UNAVAILABLE" {
				t.Fatalf("%v: got error %v (code=%q), want SW_DAEMON_UNAVAILABLE", args, runErr, errorCode(runErr))
			}
			if elapsed > 2*time.Second {
				t.Fatalf("%v took %v against wedged socket; expected fast fail within timeout", args, elapsed)
			}
			var typed *clierror.Error
			if errors.As(runErr, &typed) && strings.Contains(typed.Hint, "--key") {
				t.Fatalf("read command %v should carry read hint, not write --key hint: %q", args, typed.Hint)
			}
		})
	}
}

func TestSSEStreamSurvivesBeyondNonStreamingRequestTimeout(t *testing.T) {
	shortenDaemonTimeoutsForTest(t, 120*time.Millisecond)

	dir, err := os.MkdirTemp("/tmp", "sw-sse-timeout-")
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
	mux.HandleFunc("GET /v1/operations/op_slow/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// Wait longer than daemonRequestTimeout (120ms) before delivering settled event.
		timer := time.NewTimer(260 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		_, _ = fmt.Fprint(w, "id: 1\nevent: settled\ndata: {\"kind\":\"settled\"}\n\n")
		w.(http.Flusher).Flush()
	})
	mux.HandleFunc("GET /v1/operations/op_slow", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(contract.Operation{
			ID:         "op_slow",
			Capability: capability.MachineStartV1,
			State:      contract.OperationStateSucceeded,
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(sock)
	op, err := client.follow(t.Context(), "op_slow", "dmn_1", nil)
	if err != nil {
		t.Fatalf("SSE stream should not time out after headers arrive: %v", err)
	}
	if op.State != contract.OperationStateSucceeded {
		t.Fatalf("unexpected op state: %+v", op)
	}
}

func TestWriteIntentPreservesWriteSafeHintOnPreFlightGETFailure(t *testing.T) {
	shortenDaemonTimeoutsForTest(t, 150*time.Millisecond)
	shortenSafeReadBackoffForTest(t, time.Millisecond)

	dir, err := os.MkdirTemp("/tmp", "sw-write-hint-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	// Create a stale socket file with no listener so connects fail immediately with ECONNREFUSED.
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Direct submitRoot fails on pre-flight GET /v1/daemon -> MUST carry write-safe --key hint.
	access := newDaemonAccess(sock, filepath.Join(dir, "intents"), io.Discard)
	access.client.retry = 0
	_, _, _, err = access.submitRoot(t.Context(), capability.IngressPinV1, "pin-key-1", true, map[string]any{"machine": "docker/app", "port": 5000})
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_DAEMON_UNAVAILABLE" {
		t.Fatalf("expected SW_DAEMON_UNAVAILABLE, got %v", err)
	}
	if !strings.Contains(typed.Hint, "--key") || strings.Contains(typed.Hint, "Run the command again") {
		t.Fatalf("write pre-flight GET must carry write-safe --key hint, got: %q", typed.Hint)
	}

	// 2. fleet wake fails on pre-flight GET /v1/views/machines -> MUST carry write-safe --key hint.
	var out, errBuf bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out:          &out,
		ErrOut:       &errBuf,
		DaemonSocket: sock,
		IntentDir:    filepath.Join(dir, "intents"),
		StartupArgs:  []string{"fleet", "wake", "app"},
	})
	cmd.SetArgs([]string{"fleet", "wake", "app"})
	wakeErr := cmd.Execute()
	var wakeTyped *clierror.Error
	if !errors.As(wakeErr, &wakeTyped) || wakeTyped.Code != "SW_DAEMON_UNAVAILABLE" {
		t.Fatalf("expected SW_DAEMON_UNAVAILABLE from fleet wake, got %v", wakeErr)
	}
	if !strings.Contains(wakeTyped.Hint, "--key") || strings.Contains(wakeTyped.Hint, "Run the command again") {
		t.Fatalf("fleet wake pre-flight GET must carry write-safe --key hint, got: %q", wakeTyped.Hint)
	}
}

func TestCollectStatusReportDoesNotPaginateUnboundedClaims(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sw-status-claims-")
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
	var claimQueries []string
	var machinesRows atomic.Value
	machinesRows.Store([]map[string]any{
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": "docker/app-a", "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": "app-a", "provider": "docker", "state": "running"},
		}},
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": "docker/app-b", "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": "app-b", "provider": "docker", "state": "running"},
		}},
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/{name}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("name") {
		case "machines":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "c1", "coverage": []any{}, "rows": machinesRows.Load(), "omissions": map[string]any{},
			})
		case "claims":
			mu.Lock()
			claimQueries = append(claimQueries, r.URL.RawQuery)
			mu.Unlock()
			subj := r.URL.Query().Get("subject")
			if r.URL.Query().Get("cursor") != "" {
				t.Errorf("collectStatusReport must never follow claims continuation cursor: %s", r.URL.RawQuery)
			}
			rows := []map[string]any{}
			if subj == "docker/app-a" {
				rows = append(rows, map[string]any{
					"current": map[string]any{"subject": "docker/app-a", "type": "serves", "owner": "dmn_1", "object": map[string]any{"slot": "api"}},
				})
			}
			// Always advertise a continuation token to verify the client stops after 1 bounded page.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor":    "c1",
				"coverage":  []any{},
				"rows":      rows,
				"omissions": map[string]any{"continuation": "next-page-token"},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "c1", "coverage": []any{}, "rows": []any{}, "omissions": map[string]any{},
			})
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
	mu.Lock()
	gotQueries := append([]string(nil), claimQueries...)
	claimQueries = nil
	mu.Unlock()
	if len(gotQueries) != 4 {
		t.Fatalf("expected exactly 4 filtered claims reads (subject + resource/serves per machine), got %d: %v", len(gotQueries), gotQueries)
	}
	wantFilters := map[string]int{
		"subject=docker/app-a":              0,
		"subject=docker/app-b":              0,
		"resource=docker/app-a&type=serves": 0,
		"resource=docker/app-b&type=serves": 0,
	}
	for _, q := range gotQueries {
		vals, parseErr := url.ParseQuery(q)
		if parseErr != nil {
			t.Fatalf("parse claims query %q: %v", q, parseErr)
		}
		if vals.Has("cursor") {
			t.Fatalf("claims query paginated with cursor: %q", q)
		}
		for k, vs := range vals {
			switch k {
			case "bytes", "rows", "subject", "resource", "type":
			default:
				t.Fatalf("claims query had unexpected parameter %q: %q", k, q)
			}
			if len(vs) != 1 || vs[0] == "" {
				t.Fatalf("claims query had duplicate or empty parameter %q=%v: %q", k, vs, q)
			}
		}
		var filterKey string
		switch {
		case vals.Has("subject") && !vals.Has("resource") && !vals.Has("type"):
			filterKey = "subject=" + vals.Get("subject")
		case vals.Has("resource") && vals.Has("type") && !vals.Has("subject"):
			filterKey = "resource=" + vals.Get("resource") + "&type=" + vals.Get("type")
		default:
			t.Fatalf("claims query had unexpected filter parameters: %q", q)
		}
		if _, ok := wantFilters[filterKey]; !ok {
			t.Fatalf("unexpected claims filter %q in query %q", filterKey, q)
		}
		wantFilters[filterKey]++
	}
	for k, count := range wantFilters {
		if count != 1 {
			t.Fatalf("expected filter %q exactly once, got %d (queries=%v)", k, count, gotQueries)
		}
	}
	if len(report.Services) != 1 || report.Services[0].Service != "api" || report.Services[0].Machine != "docker/app-a" {
		t.Fatalf("unexpected services decoded from filtered claims: %+v", report.Services)
	}

	// Empty machines list should make ZERO claims requests.
	machinesRows.Store([]map[string]any{})
	if _, err := collectStatusReport(t.Context(), access, false, false); err != nil {
		t.Fatalf("collectStatusReport (empty machines) failed: %v", err)
	}
	mu.Lock()
	emptyQueries := append([]string(nil), claimQueries...)
	mu.Unlock()
	if len(emptyQueries) != 0 {
		t.Fatalf("expected 0 claims requests when no machines exist, got %v", emptyQueries)
	}
}

func TestExplicitKeyReuseRejectsDifferingCanonicalArguments(t *testing.T) {
	f := newFakeForged(t)
	doc := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type":    "object",
		"properties": map[string]any{
			"machine":             map[string]any{"type": "string"},
			"instance":            map[string]any{"type": "string"},
			"resource_generation": map[string]any{"type": "integer"},
			"port":                map[string]any{"type": "integer"},
			"share_id":            map[string]any{"type": "string"},
		},
	}
	digest, err := kernel.DigestOf(doc)
	if err != nil {
		t.Fatal(err)
	}
	f.document = doc
	f.schema = string(digest)
	f.capabilities = append(f.capabilities, capability.IngressUnpinV1, capability.IngressPinV1, capability.IngressRevokeV1)

	access := newDaemonAccess(f.socket, f.intents, io.Discard)

	// 1. Submit ingress.unpin.v1 for port 5000 under explicit --key.
	op1, accepted, _, err := access.submitRoot(t.Context(), capability.IngressUnpinV1, "unpin-key", true, map[string]any{"port": 5000})
	if err != nil || !accepted {
		t.Fatalf("first unpin submit failed: op=%+v accepted=%v err=%v", op1, accepted, err)
	}

	// 2. Replaying with identical arguments (even int vs float64) returns the same Operation without submitting again.
	before := f.sends
	opReplay, accepted, _, err := access.submitRoot(t.Context(), capability.IngressUnpinV1, "unpin-key", true, map[string]any{"port": float64(5000)})
	if err != nil || accepted || opReplay.ID != op1.ID || f.sends != before {
		t.Fatalf("matching replay failed: op=%+v accepted=%v sends=%d->%d err=%v", opReplay, accepted, before, f.sends, err)
	}

	// 3. Reusing --key for a different port (no "machine" arg!) MUST fail with SW_INTENT_KEY_USED.
	_, _, _, err = access.submitRoot(t.Context(), capability.IngressUnpinV1, "unpin-key", true, map[string]any{"port": 5001})
	if errorCode(err) != "SW_INTENT_KEY_USED" {
		t.Fatalf("reusing key for port 5001 after 5000: got %v (code=%q), want SW_INTENT_KEY_USED", err, errorCode(err))
	}

	// 4. Same machine, different port on ingress.pin.v1 MUST fail with SW_INTENT_KEY_USED.
	_, _, _, err = access.submitRoot(t.Context(), capability.IngressPinV1, "pin-key", true, map[string]any{"machine": "docker/app", "port": 5000})
	if err != nil {
		t.Fatalf("first pin failed: %v", err)
	}
	_, _, _, err = access.submitRoot(t.Context(), capability.IngressPinV1, "pin-key", true, map[string]any{"machine": "docker/app", "port": 5001})
	if errorCode(err) != "SW_INTENT_KEY_USED" {
		t.Fatalf("reusing key for pin port 5001 on same machine: got %v (code=%q), want SW_INTENT_KEY_USED", err, errorCode(err))
	}

	// 5. Differing share_id on ingress.revoke.v1 MUST fail with SW_INTENT_KEY_USED.
	_, _, _, err = access.submitRoot(t.Context(), capability.IngressRevokeV1, "revoke-key", true, map[string]any{"share_id": "sh_1"})
	if err != nil {
		t.Fatalf("first revoke failed: %v", err)
	}
	_, _, _, err = access.submitRoot(t.Context(), capability.IngressRevokeV1, "revoke-key", true, map[string]any{"share_id": "sh_2"})
	if errorCode(err) != "SW_INTENT_KEY_USED" {
		t.Fatalf("reusing key for share_id sh_2 after sh_1: got %v (code=%q), want SW_INTENT_KEY_USED", err, errorCode(err))
	}

	// 6. Retry of machine.start.v1 with moved resource_generation still replays cleanly.
	opStart, _, _, err := access.submitRoot(t.Context(), capability.MachineStartV1, "wake-key", true, map[string]any{
		"machine": "docker/app", "instance": "docker", "resource_generation": 14,
	})
	if err != nil {
		t.Fatalf("first start failed: %v", err)
	}
	opStartReplay, accepted, _, err := access.submitRoot(t.Context(), capability.MachineStartV1, "wake-key", true, map[string]any{
		"machine": "docker/app", "instance": "docker", "resource_generation": 15,
	})
	if err != nil || accepted || opStartReplay.ID != opStart.ID {
		t.Fatalf("expected generation-tolerant replay for same machine/instance, got op=%+v accepted=%v err=%v", opStartReplay, accepted, err)
	}
}

func TestStatusDoesNotPrintFalseZeroBurnRateForDegradedEconomics(t *testing.T) {
	t.Run("degraded non-local provider reports unknown burn rate and warning", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "boat", "current": map[string]any{
				"host": "local", "machine": "boat/app", "provider_instance": "boat", "observed": "running",
				"fleet": map[string]any{"name": "app", "provider": "boat", "state": "running"},
			}},
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "boat", "kind": "boat", "health": "unavailable",
			}},
		}
		access := daemonAccess{client: newDaemonClient(f.socket), contextName: "default"}
		report, err := collectStatusReport(t.Context(), access, false, false)
		if err != nil {
			t.Fatalf("collectStatusReport failed: %v", err)
		}
		if !report.BurnRateUnknown {
			t.Fatalf("expected BurnRateUnknown=true for degraded provider, got %+v", report)
		}
		if len(report.Workspaces) != 1 || !report.Workspaces[0].RateUnknown {
			t.Fatalf("expected workspace RateUnknown=true, got %+v", report.Workspaces)
		}
		if !strings.Contains(strings.Join(report.Warnings, ";"), "economics unavailable") {
			t.Fatalf("expected economics unavailable warning, got %v", report.Warnings)
		}

		var out bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetOut(&out)
		if err := renderStatusReport(cmd, &globalOptions{format: output.Table}, report); err != nil {
			t.Fatal(err)
		}
		rendered := out.String()
		if strings.Contains(rendered, "$0.00/hr") {
			t.Fatalf("must never print false $0.00/hr when provider economics are degraded:\n%s", rendered)
		}
		if !strings.Contains(rendered, "Burn rate: unknown") || !strings.Contains(rendered, "unknown") {
			t.Fatalf("expected 'Burn rate: unknown' in output:\n%s", rendered)
		}
	})

	t.Run("known local_free and explicit zero remote providers still print $0.00/hr", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "docker", "current": map[string]any{
				"host": "local", "machine": "docker/dev", "provider_instance": "docker", "observed": "running",
				"fleet": map[string]any{"name": "dev", "provider": "docker", "state": "running"},
			}},
			{"source": "exe", "current": map[string]any{
				"host": "local", "machine": "exe/dev", "provider_instance": "exe", "observed": "running",
				"fleet": map[string]any{"name": "dev", "provider": "exe", "state": "running"},
			}},
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "docker", "kind": "docker", "health": "ok",
				"economics": map[string]any{"billing_model": "local_free"},
			}},
			{"current": map[string]any{
				"instance": "exe", "kind": "exe", "health": "ok",
				"cost": map[string]any{"currency": "USD", "per_hour": 0.0},
			}},
		}
		access := daemonAccess{client: newDaemonClient(f.socket), contextName: "default"}
		report, err := collectStatusReport(t.Context(), access, false, false)
		if err != nil {
			t.Fatalf("collectStatusReport failed: %v", err)
		}
		if report.BurnRateUnknown || report.BurnRatePerHr != 0 {
			t.Fatalf("expected known $0.00/hr, got %+v", report)
		}
		var out bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetOut(&out)
		if err := renderStatusReport(cmd, &globalOptions{format: output.Table}, report); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Burn rate: $0.00/hr") {
			t.Fatalf("expected Burn rate: $0.00/hr, got:\n%s", out.String())
		}
	})

	t.Run("mixed known paid and degraded unknown shows partial rate plus unknown", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "boat", "current": map[string]any{
				"host": "local", "machine": "boat/known", "provider_instance": "boat", "observed": "running",
				"fleet": map[string]any{"name": "known", "provider": "boat", "state": "running"},
			}},
			{"source": "fly", "current": map[string]any{
				"host": "local", "machine": "fly/degraded", "provider_instance": "fly", "observed": "running",
				"fleet": map[string]any{"name": "degraded", "provider": "fly", "state": "running"},
			}},
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "boat", "kind": "boat", "health": "ok",
				"economics": map[string]any{
					"billing_model": "payg",
					"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.14}},
				},
			}},
			{"current": map[string]any{
				"instance": "fly", "kind": "fly", "health": "stale",
			}},
		}
		access := daemonAccess{client: newDaemonClient(f.socket), contextName: "default"}
		report, err := collectStatusReport(t.Context(), access, false, false)
		if err != nil {
			t.Fatalf("collectStatusReport failed: %v", err)
		}
		var out bytes.Buffer
		cmd := &cobra.Command{Use: "sw"}
		cmd.SetOut(&out)
		if err := renderStatusReport(cmd, &globalOptions{format: output.Table}, report); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Burn rate: $0.14/hr (+ unknown)") {
			t.Fatalf("expected partial burn rate + unknown, got:\n%s", out.String())
		}
	})
}
