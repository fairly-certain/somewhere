package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// startMultiVPNFakeDaemon serves a minimal swd HTTP-over-Unix socket handling
// GET /v1/views/vpn (with multi-VPN profile rows) and POST /v1/intents + GET /v1/operations/{id}
// for vpn.profile.disconnect.v1, vpn.profile.delete.v1, and vpn.profile.switch-default.v1.
func startMultiVPNFakeDaemon(t *testing.T) (socketPath string, calls *[]map[string]any, mu *sync.Mutex) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "forge-mvpn-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "sw-api.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var recorded []map[string]any
	var lock sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view":      "daemon",
			"arguments": map[string]string{"daemon": "dmn_01"},
			"rows":      []map[string]any{},
		})
	})
	mux.HandleFunc("GET /v1/views/daemon", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "daemon",
			"rows": []map[string]any{{"id": "dmn_01", "epoch": 1, "build": "test"}},
		})
	})
	profileIDSchemaDoc := map[string]any{
		"additionalProperties": false,
		"properties":           map[string]any{"id": map[string]any{"type": "string"}},
		"required":             []string{"id"},
		"type":                 "object",
	}
	profileIDSchemaDigest, err := kernel.DigestOf(profileIDSchemaDoc)
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"digest":  profileIDSchemaDigest,
			"dialect": "https://json-schema.org/draft/2020-12/schema",
			"schema":  profileIDSchemaDoc,
			"limits":  map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "registry",
			"rows": []map[string]any{
				{"capability": capability.VpnProfileDisconnectV1, "schema_in": profileIDSchemaDigest},
				{"capability": capability.VpnProfileDeleteV1, "schema_in": profileIDSchemaDigest},
				{"capability": capability.VpnProfileSwitchDefaultV1, "schema_in": profileIDSchemaDigest},
			},
		})
	})
	mux.HandleFunc("GET /v1/views/vpn", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "vpn",
			"rows": []map[string]any{
				{"current": map[string]any{"kind": "placement", "placement": map[string]any{"contract_version": 9, "mode": "managed", "gateway_placement": "local-linux"}}},
				{
					"current": map[string]any{
						"kind": "profile:work",
						"profile": map[string]any{
							"id": "work", "driver": "openvpn", "placement": "userspace",
							"default": true, "state": "connected", "enabled": true,
							"domains": []string{"acme.example"},
						},
					},
				},
				{
					"current": map[string]any{
						"kind": "profile:client-b",
						"profile": map[string]any{
							"id": "client-b", "driver": "wireguard", "placement": "userspace",
							"default": false, "state": "connected", "enabled": true,
							"domains": []string{"corp.clientb.internal"}, "socks_addr": "127.0.0.1:1082",
						},
					},
				},
			},
		})
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Capability string         `json:"capability"`
			Arguments  map[string]any `json:"arguments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		lock.Lock()
		recorded = append(recorded, map[string]any{
			"capability": body.Capability,
			"arguments":  body.Arguments,
		})
		lock.Unlock()
		profileID, _ := body.Arguments["id"].(string)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "op_vpn_1",
			"capability": body.Capability,
			"state":      "succeeded",
			"result": map[string]any{
				"summary": "VPN profile " + profileID + " updated",
				"profile": map[string]any{
					"id":     profileID,
					"driver": "wireguard",
					"state":  "disconnected",
				},
			},
		})
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: settled\ndata: {\"state\":\"succeeded\"}\n\n"))
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, _ *http.Request) {
		lock.Lock()
		last := recorded[len(recorded)-1]
		lock.Unlock()
		capName, _ := last["capability"].(string)
		args, _ := last["arguments"].(map[string]any)
		profileID, _ := args["id"].(string)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "op_vpn_1",
			"capability": capName,
			"state":      "succeeded",
			"result": map[string]any{
				"summary": "VPN profile " + profileID + " updated",
				"profile": map[string]any{
					"id":     profileID,
					"driver": "wireguard",
					"state":  "disconnected",
				},
			},
		})
	})
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, &recorded, &lock
}

func runVPNCLICommand(t *testing.T, sock string, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root := NewRootCommand(Dependencies{
		DaemonSocket: sock,
		IntentDir:    t.TempDir(),
		Out:          &stdout,
		ErrOut:       &stderr,
	})
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), err
}

func TestVPNListAndProfileOperationsThroughDaemon(t *testing.T) {
	sock, calls, mu := startMultiVPNFakeDaemon(t)

	// 1. `sw vpn list` renders aligned table with all simultaneous profiles.
	out, err := runVPNCLICommand(t, sock, "vpn", "list")
	if err != nil {
		t.Fatalf("vpn list: %v", err)
	}
	for _, want := range []string{"NAME", "work*", "openvpn", "client-b", "wireguard", "corp.clientb.internal", "socks:127.0.0.1:1082"} {
		if !strings.Contains(out, want) {
			t.Fatalf("vpn list table missing %q:\n%s", want, out)
		}
	}

	// 2. `sw vpn list --output json` decodes structured profiles.
	jsonOut, err := runVPNCLICommand(t, sock, "--output", "json", "vpn", "list")
	if err != nil {
		t.Fatalf("vpn list --output json: %v", err)
	}
	var profiles []vpnProfileRow
	if err := json.Unmarshal([]byte(jsonOut), &profiles); err != nil || len(profiles) != 2 {
		t.Fatalf("decoded profiles=%+v err=%v", profiles, err)
	}

	// 3. `sw vpn disconnect client-b`, `sw vpn default client-b`, `sw vpn delete client-b` route via typed multi-VPN verbs.
	if _, err := runVPNCLICommand(t, sock, "vpn", "disconnect", "client-b"); err != nil {
		t.Fatalf("vpn disconnect client-b: %v", err)
	}
	if _, err := runVPNCLICommand(t, sock, "vpn", "default", "client-b"); err != nil {
		t.Fatalf("vpn default client-b: %v", err)
	}
	if _, err := runVPNCLICommand(t, sock, "vpn", "delete", "client-b"); err != nil {
		t.Fatalf("vpn delete client-b: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*calls) != 3 {
		t.Fatalf("want 3 calls, got %d", len(*calls))
	}
	if (*calls)[0]["capability"] != capability.VpnProfileDisconnectV1 || (*calls)[0]["arguments"].(map[string]any)["id"] != "client-b" {
		t.Fatalf("call 0 = %#v", (*calls)[0])
	}
	if (*calls)[1]["capability"] != capability.VpnProfileSwitchDefaultV1 || (*calls)[1]["arguments"].(map[string]any)["id"] != "client-b" {
		t.Fatalf("call 1 = %#v", (*calls)[1])
	}
	if (*calls)[2]["capability"] != capability.VpnProfileDeleteV1 || (*calls)[2]["arguments"].(map[string]any)["id"] != "client-b" {
		t.Fatalf("call 2 = %#v", (*calls)[2])
	}
}

func TestVPNSwitchDefaultAndDirectListAgainstMultiControlSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var mu sync.Mutex
	defaultID := "work"
	dir, err := os.MkdirTemp("/tmp", "forge-mctl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "multi.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/vpns", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		def := defaultID
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vpns": []vpnProfileRow{
				{ID: "work", Driver: "openvpn", Default: def == "work", State: "disconnected", Domains: []string{"acme.example"}},
				{ID: "client-b", Driver: "wireguard", Default: def == "client-b", State: "disconnected", Domains: []string{"corp.clientb.internal"}},
			},
		})
	})
	mux.HandleFunc("POST /v1/control", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Action string `json:"action"`
			VPN    string `json:"vpn"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Action == "switch-default" {
			mu.Lock()
			defaultID = req.VPN
			mu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "default": req.VPN})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	// Wait until the control socket accepts connections.
	for range 50 {
		if _, err := fetchMultiVPNProfiles(ctx, sock); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("multi control socket never came up")
		case <-time.After(20 * time.Millisecond):
		}
	}

	// `sw vpn switch client-b --multi-socket <sock>` switches default on the control socket.
	out, err := runVPNCLICommand(t, "/nonexistent", "vpn", "switch", "client-b", "--multi-socket", sock)
	if err != nil {
		t.Fatalf("vpn switch client-b: %v", err)
	}
	if !strings.Contains(out, "Default VPN switched to client-b.") {
		t.Fatalf("unexpected output: %q", out)
	}
	mu.Lock()
	gotDefault := defaultID
	mu.Unlock()
	if gotDefault != "client-b" {
		t.Fatalf("manager default = %q, want client-b", gotDefault)
	}

	// `sw vpn list --multi-socket <sock>` reads directly from the control socket.
	listOut, err := runVPNCLICommand(t, "/nonexistent", "vpn", "list", "--multi-socket", sock)
	if err != nil {
		t.Fatalf("vpn list --multi-socket: %v", err)
	}
	if !strings.Contains(listOut, "client-b*") {
		t.Fatalf("expected client-b* as default in:\n%s", listOut)
	}
}

func TestMultiVPNPlistDocumentContainsExpectedFlags(t *testing.T) {
	t.Parallel()
	plist := multiVPNPlistDocument(
		"/usr/local/libexec/sw-vpn/sw-vpnd-multi",
		"/var/run/somewhere/vpnd/control.sock",
		"/var/db/somewhere/vpnd",
		"/usr/local/libexec/sw-vpn/openvpn",
		"0123456789abcdef",
		"",
		501,
	)
	for _, want := range []string{
		"<string>" + multiVPNHelperLabel + "</string>",
		"<string>--no-autostart</string>",
		"<string>--state-dir</string>",
		"<string>/var/db/somewhere/vpnd</string>",
		"<string>--openvpn-sha256</string>",
		"<string>0123456789abcdef</string>",
		"<string>--client-uid</string>",
		"<string>501</string>",
		"<string>/usr/bin:/bin:/usr/sbin:/sbin</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "/opt/homebrew") || strings.Contains(plist, "--config") {
		t.Fatalf("plist must not contain /opt/homebrew or --config:\n%s", plist)
	}
}

func TestSettledResultDecodesTopLevelTypedOutputWithoutMachineWrapper(t *testing.T) {
	t.Parallel()
	resMap := map[string]any{
		"profile": map[string]any{
			"id":     "work",
			"driver": "openvpn",
			"state":  "connected",
		},
		"summary": "VPN profile work is connected.",
	}
	op := contract.Operation{
		ID:     "op_test_1",
		State:  contract.OperationStateSucceeded,
		Result: &resMap,
	}
	var out struct {
		Profile vpnProfileRow `json:"profile"`
	}
	if err := settledResult(op, &out); err != nil {
		t.Fatalf("settledResult: %v", err)
	}
	if out.Profile.ID != "work" || out.Profile.State != "connected" {
		t.Fatalf("unexpected decoded profile: %+v", out.Profile)
	}
}

func TestVPNStatusDisplaysExternalModeAndTargets(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "forge-vpn-ext-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "sw-api.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/vpn", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "vpn",
			"rows": []map[string]any{
				{
					"current": map[string]any{
						"kind": "placement",
						"placement": map[string]any{
							"contract_version": 9,
							"mode":             "external",
							"external": map[string]any{
								"state": "reachable",
								"targets": []map[string]any{
									{"target": "db.internal:5432", "reachable": true},
								},
							},
						},
					},
				},
			},
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	textOut, err := runVPNCLICommand(t, sock, "vpn", "status")
	if err != nil {
		t.Fatalf("vpn status text: %v", err)
	}
	if !strings.Contains(textOut, "vpn: external (reachable)") || !strings.Contains(textOut, "db.internal:5432: reachable") {
		t.Fatalf("expected external reachable status in:\n%s", textOut)
	}
	if strings.Contains(textOut, "unconfigured") {
		t.Fatalf("external reachable status must not report unconfigured:\n%s", textOut)
	}

	jsonOut, err := runVPNCLICommand(t, sock, "vpn", "status", "-o", "json")
	if err != nil {
		t.Fatalf("vpn status json: %v", err)
	}
	var decoded vpnStatusOutput
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("decode vpn status json: %v\n%s", err, jsonOut)
	}
	if decoded.Mode != "external" || decoded.State != "reachable" || decoded.External == nil || len(decoded.External.Targets) != 1 {
		t.Fatalf("unexpected decoded external status: %+v", decoded)
	}
}

func TestVPNStatusPreservesExternalUnreachableAlongsideProfiles(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "forge-vpn-ext-prof-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "sw-api.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/vpn", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "vpn",
			"rows": []map[string]any{
				{
					"current": map[string]any{
						"kind": "placement",
						"placement": map[string]any{
							"contract_version": 9,
							"mode":             "external",
							"external": map[string]any{
								"state": "unreachable",
								"targets": []map[string]any{
									{"target": "db.internal:5432", "reachable": false, "error": "connection refused"},
								},
							},
						},
					},
				},
				{
					"current": map[string]any{
						"kind": "profile:work",
						"profile": map[string]any{
							"id":      "work",
							"driver":  "openvpn",
							"state":   "disconnected",
							"default": true,
							"enabled": true,
						},
					},
				},
			},
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	textOut, err := runVPNCLICommand(t, sock, "vpn", "status")
	if err != nil {
		t.Fatalf("vpn status text: %v", err)
	}
	for _, want := range []string{"vpn: external (unreachable)", "db.internal:5432: unreachable (connection refused)", "work*"} {
		if !strings.Contains(textOut, want) {
			t.Fatalf("expected %q in output:\n%s", want, textOut)
		}
	}

	jsonOut, err := runVPNCLICommand(t, sock, "vpn", "status", "-o", "json")
	if err != nil {
		t.Fatalf("vpn status json: %v", err)
	}
	var decoded vpnStatusOutput
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("decode vpn status json: %v\n%s", err, jsonOut)
	}
	if decoded.Mode != "external" || decoded.State != "unreachable" || len(decoded.Profiles) != 1 {
		t.Fatalf("unexpected decoded external+profile status: %+v", decoded)
	}
}

func TestVPNDomainsRemoveLastSendsEmptyJSONArray(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "forge-vpn-domrm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "sw-api.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	openObjSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":      map[string]any{"type": "string"},
			"driver":  map[string]any{"type": "string"},
			"domains": map[string]any{"type": "array"},
			"enabled": map[string]any{"type": "boolean"},
		},
	}
	openObjDigest, err := kernel.DigestOf(openObjSchema)
	if err != nil {
		t.Fatal(err)
	}
	var rawBody []byte
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view":      "daemon",
			"arguments": map[string]string{"daemon": "dmn_01"},
			"rows":      []map[string]any{},
		})
	})
	mux.HandleFunc("GET /v1/views/daemon", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "daemon",
			"rows": []map[string]any{{"id": "dmn_01", "epoch": 1, "build": "test"}},
		})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"digest":  openObjDigest,
			"dialect": "https://json-schema.org/draft/2020-12/schema",
			"schema":  openObjSchema,
			"limits":  map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "registry",
			"rows": []map[string]any{
				{"capability": capability.VpnProfileUpsertV1, "schema_in": openObjDigest},
			},
		})
	})
	mux.HandleFunc("GET /v1/views/vpn", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "vpn",
			"rows": []map[string]any{
				{
					"current": map[string]any{
						"kind": "profile:work",
						"profile": map[string]any{
							"id": "work", "driver": "openvpn", "default": true, "enabled": true,
							"state": "connected", "domains": []string{"acme.example"},
						},
					},
				},
			},
		})
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		mu.Lock()
		rawBody = buf.Bytes()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "op_dom_rm_1",
			"capability": capability.VpnProfileUpsertV1,
			"state":      "succeeded",
			"result":     map[string]any{"profile": map[string]any{"id": "work", "driver": "openvpn", "domains": []string{}}},
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	if _, err := runVPNCLICommand(t, sock, "vpn", "domains", "rm", "acme.example"); err != nil {
		t.Fatalf("vpn domains rm: %v", err)
	}
	mu.Lock()
	got := string(rawBody)
	mu.Unlock()
	if !strings.Contains(got, `"domains":[]`) {
		t.Fatalf("expected non-null empty domains array in intent body, got: %s", got)
	}
}
