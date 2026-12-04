package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func TestMachineURLCommandLocalAndBoatPreviews(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fmu-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	daemonSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/views/machines":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rows": []map[string]any{
					{
						"key":    "local/int-9313",
						"source": "local",
						"current": map[string]any{
							"host":              "maybe",
							"machine":           "firecracker/int-9313",
							"provider_instance": "local",
							"observed":          "running",
							"address":           "172.16.0.14",
							"fleet": map[string]any{
								"name":         "int-9313",
								"provider":     "firecracker",
								"frontend_url": "http://int-9313.localhost:30000/",
								"mis_url":      "http://int-9313.localhost:8080/mis/",
							},
						},
					},
					{
						"key":    "boat-app-core/core-check",
						"source": "boat-app-core",
						"current": map[string]any{
							"host":              "maybe",
							"machine":           "boat/core-check",
							"provider_instance": "boat-app-core",
							"external_id":       "bx_test123",
							"observed":          "running",
							"address":           "https://box-node-abc-30000.on.boat.dev",
							"fleet": map[string]any{
								"name":     "core-check",
								"provider": "boat",
								"address":  "https://box-node-abc-30000.on.boat.dev",
							},
						},
					},
				},
				"coverage": []map[string]any{
					{"source": "local", "status": "checked", "freshness": "current"},
					{"source": "boat-app-core", "status": "checked", "freshness": "current"},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "coverage": []any{}})
		}
	})}
	go func() { _ = daemonSrv.Serve(listener) }()
	t.Cleanup(func() { _ = daemonSrv.Close() })

	boatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sandboxes/bx_test123/host" || r.Header.Get("Authorization") != "Bearer test-boat-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body struct {
			Port int `json:"port"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"url": "https://box-node-abc-30000.on.boat.dev/?_token=secret_preview_tok",
		})
	}))
	t.Cleanup(boatSrv.Close)

	origBase := boatPreviewAPIBase
	origOpener := machineBrowserOpener
	boatPreviewAPIBase = boatSrv.URL
	t.Cleanup(func() {
		boatPreviewAPIBase = origBase
		machineBrowserOpener = origOpener
	})
	t.Setenv("BOAT_API_KEY", "test-boat-key")

	// 1. Local Firecracker machine returns .localhost URL.
	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
	root.SetArgs([]string{"machine", "url", "int-9313"})
	if err := root.Execute(); err != nil {
		t.Fatalf("local url: %v", err)
	}
	if strings.TrimSpace(out.String()) != "http://int-9313.localhost:30000/" {
		t.Fatalf("local url = %q", out.String())
	}

	// 1b. Non-default port on local Firecracker machine with an IP emits *.sw.localhost instead of raw IP.
	out.Reset()
	errOut.Reset()
	root = NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
	root.SetArgs([]string{"machine", "url", "int-9313", "--port", "5173"})
	if err := root.Execute(); err != nil {
		t.Fatalf("local custom port url: %v", err)
	}
	if strings.TrimSpace(out.String()) != "http://int-9313.sw.localhost:5173/" {
		t.Fatalf("local custom port url = %q", out.String())
	}

	// 2. Boat machine resolved by provider-instance/name prints clean URL without leaking _token.
	out.Reset()
	errOut.Reset()
	root = NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
	root.SetArgs([]string{"machine", "url", "boat-app-core/core-check"})
	if err := root.Execute(); err != nil {
		t.Fatalf("boat clean url: %v", err)
	}
	if strings.TrimSpace(out.String()) != "https://box-node-abc-30000.on.boat.dev" {
		t.Fatalf("boat clean url = %q", out.String())
	}
	if strings.Contains(out.String(), "_token") {
		t.Fatalf("default output must not leak _token: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "--open") {
		t.Fatalf("expected hint about --open on stderr, got %q", errOut.String())
	}

	// 3. --open passes tokenized URL to browser opener while stdout stays token-free.
	var openedURL string
	machineBrowserOpener = func() BrowserOpener {
		return func(_ context.Context, raw string) (bool, error) {
			openedURL = raw
			return true, nil
		}
	}
	out.Reset()
	errOut.Reset()
	root = NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
	root.SetArgs([]string{"machine", "url", "boat-app-core/core-check", "--open"})
	if err := root.Execute(); err != nil {
		t.Fatalf("boat --open: %v", err)
	}
	if openedURL != "https://box-node-abc-30000.on.boat.dev/?_token=secret_preview_tok" {
		t.Fatalf("browser opened %q", openedURL)
	}
	if strings.Contains(out.String(), "_token") {
		t.Fatalf("--open stdout must not leak _token: %q", out.String())
	}

	// 4. --token explicitly returns the tokenized URL for one-click local use.
	out.Reset()
	errOut.Reset()
	root = NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
	root.SetArgs([]string{"machine", "url", "boat-app-core/core-check", "--token"})
	if err := root.Execute(); err != nil {
		t.Fatalf("boat --token: %v", err)
	}
	if strings.TrimSpace(out.String()) != "https://box-node-abc-30000.on.boat.dev/?_token=secret_preview_tok" {
		t.Fatalf("boat --token = %q", out.String())
	}
}

func TestMachineCreateAndDestroyForwardProviderInstance(t *testing.T) {
	f := newFakeForged(t)
	f.document["properties"].(map[string]any)["force"] = map[string]any{"type": "boolean"}
	digest, err := kernel.DigestOf(f.document)
	if err != nil {
		t.Fatal(err)
	}
	f.schema = string(digest)
	f.lifecycle = cliLifecycleResult{Machine: "boat-app-small/ui-check", Action: "created"}

	// 1. forge machine create --instance forwards instance and qualifies machine.
	stdout, _, err := f.run(t, "machine", "create", "ui-check", "--instance", "boat-app-small")
	if err != nil {
		t.Fatalf("machine create --instance: %v", err)
	}
	capName, createArgs := f.lastSent(t)
	if capName != "machine.create.v1" || createArgs["instance"] != "boat-app-small" || createArgs["machine"] != "boat-app-small/ui-check" {
		t.Fatalf("unexpected create intent %s: %+v", capName, createArgs)
	}
	if !strings.HasPrefix(stdout, "created boat-app-small/ui-check\n") || !strings.Contains(stdout, "Next:") {
		t.Fatalf("unexpected create stdout: %q", stdout)
	}

	// 2. forge machine destroy forwards provider_instance to machine.delete.v1.
	f.capabilities = append(f.capabilities, "machine.delete.v1")
	f.rows = []viewMachine{
		{
			Source:           "boat-app-small",
			Host:             "maybe",
			Machine:          "boat/ui-check",
			ProviderInstance: "boat-app-small",
			ExternalID:       "bx_ui1",
			Observed:         "stopped",
			Fleet:            dashboard.FleetMachine{Name: "ui-check", Provider: "boat", State: "stopped"},
		},
	}
	f.coverage = []contract.CoverageEntry{
		{Source: "boat-app-small", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
	}
	if _, _, err := f.run(t, "machine", "destroy", "boat-app-small/ui-check", "--yes", "--force"); err != nil {
		t.Fatalf("machine destroy: %v", err)
	}
	capName, delArgs := f.lastSent(t)
	if capName != "machine.delete.v1" || delArgs["instance"] != "boat-app-small" || delArgs["machine"] != "boat/ui-check" || delArgs["force"] != true {
		t.Fatalf("unexpected delete intent %s: %+v", capName, delArgs)
	}
}

func TestResolveMachineURLRewritesPortAndFlagsHeaderAuthForDaytonaAndE2B(t *testing.T) {
	res1, launch1, err := resolveMachineURL(context.Background(), viewMachine{
		Machine:    "daytona/dev1",
		ExternalID: "sb_day1",
		Address:    "https://30000-sb_day1.daytonaproxy01.eu",
		Fleet:      dashboard.FleetMachine{Name: "dev1", Provider: "daytona"},
	}, 5173, false, false)
	if err != nil {
		t.Fatalf("daytona url: %v", err)
	}
	if res1.URL != "https://5173-sb_day1.daytonaproxy01.eu" || launch1 != res1.URL || !res1.TokenProtected {
		t.Fatalf("unexpected daytona url: %+v launch=%q", res1, launch1)
	}

	res2, launch2, err := resolveMachineURL(context.Background(), viewMachine{
		Machine:    "e2b/dev2",
		ExternalID: "sb_e2b1",
		Address:    "https://30000-sb_e2b1.e2b.app",
		Fleet:      dashboard.FleetMachine{Name: "dev2", Provider: "e2b"},
	}, 5173, false, false)
	if err != nil {
		t.Fatalf("e2b url: %v", err)
	}
	if res2.URL != "https://5173-sb_e2b1.e2b.app" || launch2 != res2.URL || !res2.TokenProtected {
		t.Fatalf("unexpected e2b url: %+v launch=%q", res2, launch2)
	}
}

func TestMachineURLUsesServerPreviewEndpoint(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fmu-srv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var previewCalls int
	daemonSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/views/machines":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rows": []map[string]any{
					{
						"key":    "boat-app-core/core-check",
						"source": "boat-app-core",
						"current": map[string]any{
							"host":              "maybe",
							"machine":           "boat/core-check",
							"provider_instance": "boat-app-core",
							"external_id":       "bx_srv1",
							"observed":          "running",
							"preview_capable":   true,
							"endpoints": []map[string]any{
								{
									"label":  "preview",
									"port":   3000,
									"url":    "https://box-srv-3000.on.boat.dev",
									"access": "resolve",
								},
							},
							"fleet": map[string]any{
								"name":     "core-check",
								"provider": "boat",
							},
						},
					},
				},
				"coverage": []map[string]any{
					{"source": "boat-app-core", "status": "checked", "freshness": "current"},
				},
			})
		case "/v1/preview/url":
			previewCalls++
			var req struct {
				Machine  string `json:"machine"`
				Port     int    `json:"port"`
				Instance string `json:"instance"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Machine != "boat/core-check" || req.Port != 3000 || req.Instance != "boat-app-core" {
				http.Error(w, "unexpected preview body", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"contract_version": "0.1",
				"preview": map[string]any{
					"machine":           "boat/core-check",
					"provider":          "boat",
					"provider_instance": "boat-app-core",
					"external_id":       "bx_srv1",
					"port":              3000,
					"url":               "https://box-srv-3000.on.boat.dev",
					"launch_url":        "https://box-srv-3000.on.boat.dev/?_token=daemon_issued_tok",
					"token_protected":   true,
					"requires_forward":  false,
					"access":            "token_url",
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "coverage": []any{}})
		}
	})}
	go func() { _ = daemonSrv.Serve(listener) }()
	t.Cleanup(func() { _ = daemonSrv.Close() })

	// No BOAT_API_KEY in the CLI environment: resolution happens strictly server-side.
	t.Setenv("BOAT_API_KEY", "")
	origOpener := machineBrowserOpener
	t.Cleanup(func() { machineBrowserOpener = origOpener })
	var openedURL string
	machineBrowserOpener = func() BrowserOpener {
		return func(_ context.Context, raw string) (bool, error) {
			openedURL = raw
			return true, nil
		}
	}

	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
	root.SetArgs([]string{"machine", "url", "boat-app-core/core-check", "--port", "3000", "--open"})
	if err := root.Execute(); err != nil {
		t.Fatalf("server preview --open: %v", err)
	}
	if previewCalls != 1 {
		t.Fatalf("expected 1 POST /v1/preview/url call, got %d", previewCalls)
	}
	if openedURL != "https://box-srv-3000.on.boat.dev/?_token=daemon_issued_tok" {
		t.Fatalf("browser opened %q", openedURL)
	}
	if strings.TrimSpace(out.String()) != "https://box-srv-3000.on.boat.dev" {
		t.Fatalf("stdout = %q", out.String())
	}
	if strings.Contains(out.String(), "_token") {
		t.Fatalf("stdout must not leak _token: %q", out.String())
	}
}

func TestMachineURLAndOpenPropagateDaemon422NotRunningRefusal(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	daemonSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/daemon":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"view": "daemon", "cursor": "dmn_test:1:1",
				"rows": []any{map[string]any{"current": map[string]any{"daemon": "dmn_test", "epoch": 1}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/views/machines":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"view": "machines", "cursor": "dmn_test:1:1",
				"coverage": []any{map[string]any{"source": "fake", "status": "checked", "freshness": "current", "complete": true}},
				"rows": []any{map[string]any{
					"source": "fake",
					"current": map[string]any{
						"machine":           "fake/stopped-box",
						"provider_instance": "fake",
						"observed":          "stopped",
						"fleet": map[string]any{
							"name":     "stopped-box",
							"provider": "fake",
							"state":    "stopped",
						},
					},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/preview/url":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"code":    "failed",
					"reason":  "SW_MACHINE_NOT_RUNNING",
					"message": "machine fake/stopped-box is stopped",
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "coverage": []any{}})
		}
	})}
	go func() { _ = daemonSrv.Serve(listener) }()
	t.Cleanup(func() { _ = daemonSrv.Close() })

	// 1) sw machine url must propagate SW_MACHINE_NOT_RUNNING and print no URL.
	var urlOut, urlErr bytes.Buffer
	urlCmd := NewRootCommand(Dependencies{Out: &urlOut, ErrOut: &urlErr, DaemonSocket: socket, IntentDir: filepath.Join(dir, "intents")})
	urlCmd.SetArgs([]string{"machine", "url", "fake/stopped-box"})
	if err := urlCmd.Execute(); errorCode(err) != "SW_MACHINE_NOT_RUNNING" {
		t.Fatalf("sw machine url expected SW_MACHINE_NOT_RUNNING, got err=%v stdout=%q", err, urlOut.String())
	}
	if strings.Contains(urlOut.String(), "sw.localhost") {
		t.Fatalf("sw machine url must not fabricate a URL for a stopped machine: %q", urlOut.String())
	}

	// 2) sw open must also propagate SW_MACHINE_NOT_RUNNING and print no URL.
	var openOut, openErr bytes.Buffer
	openCmd := NewRootCommand(Dependencies{Out: &openOut, ErrOut: &openErr, DaemonSocket: socket, IntentDir: filepath.Join(dir, "intents")})
	openCmd.SetArgs([]string{"open", "30000", "--machine", "fake/stopped-box"})
	if err := openCmd.Execute(); errorCode(err) != "SW_MACHINE_NOT_RUNNING" {
		t.Fatalf("sw open expected SW_MACHINE_NOT_RUNNING, got err=%v stdout=%q", err, openOut.String())
	}
	if strings.Contains(openOut.String(), "sw.localhost") {
		t.Fatalf("sw open must not fabricate a URL for a stopped machine: %q", openOut.String())
	}

	// 3) Local fallback resolveMachineURL also refuses non-running machines.
	_, _, err = resolveMachineURL(context.Background(), viewMachine{
		Machine:  "fake/stopped-box",
		Observed: "stopped",
		Fleet:    dashboard.FleetMachine{Name: "stopped-box", Provider: "fake", State: "stopped"},
	}, 30000, false, false)
	if errorCode(err) != "SW_MACHINE_NOT_RUNNING" {
		t.Fatalf("resolveMachineURL expected SW_MACHINE_NOT_RUNNING for stopped row, got %v", err)
	}
}
