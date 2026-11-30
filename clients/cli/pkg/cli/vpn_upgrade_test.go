package cli

import (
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

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func startGatewayUpgradeFakeDaemon(t *testing.T) (socketPath string, calls *[]map[string]any, mu *sync.Mutex) {
	t.Helper()
	dir, err := os.MkdirTemp("", "fgu-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	const upgradeSchema = `{"additionalProperties":false,"properties":{"binary":{"type":"string"},"manifest_json":{"type":"string"},"manifest_sig":{"type":"string"},"rollback":{"type":"boolean"}},"type":"object"}`
	schemaDigest, err := kernel.DigestOf(json.RawMessage(upgradeSchema))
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
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"digest":  string(schemaDigest),
			"dialect": "https://json-schema.org/draft/2020-12/schema",
			"schema":  json.RawMessage(upgradeSchema),
			"limits":  map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "registry",
			"rows": []map[string]any{
				{"capability": "gateway.upgrade.v1", "schema_in": string(schemaDigest)},
			},
		})
	})
	buildSettled := func(capName string, args map[string]any) map[string]any {
		reason := "Gateway daemon upgraded through forged."
		upgraded := true
		if rb, _ := args["rollback"].(bool); rb {
			reason = "Gateway daemon rolled back through forged."
			upgraded = false
		}
		return map[string]any{
			"id":         "op_gw_1",
			"capability": capName,
			"state":      "succeeded",
			"result": map[string]any{
				"summary": reason,
				"machine": contract.UpgradeResult{
					ContractVersion: contract.ContractVersionV9,
					Upgraded:        upgraded,
					Reason:          reason,
				},
			},
		}
	}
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(buildSettled(body.Capability, body.Arguments))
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
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(buildSettled(capName, args))
	})

	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, &recorded, &lock
}

func TestVPNUpgradeRoutesRollbackAndSignedManifestThroughForged(t *testing.T) {
	t.Parallel()
	sock, calls, mu := startGatewayUpgradeFakeDaemon(t)
	tmp := t.TempDir()

	manifestFile := filepath.Join(tmp, "release-manifest.json")
	sigFile := filepath.Join(tmp, "release-manifest.sig")
	binFile := filepath.Join(tmp, "sw-vpnd")
	if err := os.WriteFile(manifestFile, []byte(`{"schema_version":2,"version":"v1.1.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigFile, []byte("-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binFile, []byte("fake-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. `forge vpn upgrade --rollback` routes through gateway.upgrade.v1 with {"rollback": true}.
	out, err := runVPNCLICommand(t, sock, "vpn", "upgrade", "--rollback")
	if err != nil {
		t.Fatalf("vpn upgrade --rollback: %v", err)
	}
	if !strings.Contains(out, "rolled back through forged") {
		t.Fatalf("unexpected rollback output: %q", out)
	}

	// 2. `forge vpn upgrade --manifest ... --signature ... --daemon-binary ...` routes through gateway.upgrade.v1.
	out, err = runVPNCLICommand(t, sock, "vpn", "upgrade", "--manifest", manifestFile, "--signature", sigFile, "--daemon-binary", binFile)
	if err != nil {
		t.Fatalf("vpn upgrade --manifest --signature --daemon-binary: %v", err)
	}
	if !strings.Contains(out, "upgraded through forged") {
		t.Fatalf("unexpected upgrade output: %q", out)
	}

	// 3. `forge vpn upgrade --daemon-binary ...` routes through gateway.upgrade.v1.
	if _, err := runVPNCLICommand(t, sock, "vpn", "upgrade", "--daemon-binary", binFile); err != nil {
		t.Fatalf("vpn upgrade --daemon-binary: %v", err)
	}

	// 4. Flag validation rejects conflicting or incomplete flag sets before hitting forged.
	if _, err := runVPNCLICommand(t, sock, "vpn", "upgrade", "--rollback", "--daemon-binary", binFile); err == nil {
		t.Fatal("expected error when combining --rollback and --daemon-binary")
	}
	if _, err := runVPNCLICommand(t, sock, "vpn", "upgrade", "--manifest", manifestFile); err == nil {
		t.Fatal("expected error when --manifest is passed without --signature")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(*calls) != 3 {
		t.Fatalf("want 3 daemon calls, got %d: %#v", len(*calls), *calls)
	}
	if (*calls)[0]["capability"] != "gateway.upgrade.v1" || (*calls)[0]["arguments"].(map[string]any)["rollback"] != true {
		t.Fatalf("rollback call = %#v", (*calls)[0])
	}
	args1 := (*calls)[1]["arguments"].(map[string]any)
	if (*calls)[1]["capability"] != "gateway.upgrade.v1" ||
		args1["manifest_json"] != `{"schema_version":2,"version":"v1.1.0"}` ||
		!strings.Contains(args1["manifest_sig"].(string), "SSH SIGNATURE") ||
		args1["binary"] != binFile {
		t.Fatalf("signed upgrade call = %#v", (*calls)[1])
	}
	args2 := (*calls)[2]["arguments"].(map[string]any)
	if (*calls)[2]["capability"] != "gateway.upgrade.v1" || args2["binary"] != binFile {
		t.Fatalf("binary upgrade call = %#v", (*calls)[2])
	}
}
