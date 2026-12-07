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
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
)

func startFakeNetdUnixServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sw-netd-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "control.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return sock
}

func TestVPNUplinkCreateListRevoke(t *testing.T) {
	t.Parallel()

	var (
		mu      sync.Mutex
		uplinks = map[string]netdUplinkGrant{}
	)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/uplinks", func(w http.ResponseWriter, r *http.Request) {
		var req netdCreateUplinkRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		id := req.ID
		if id == "" {
			id = "ul-generated-1"
		}
		grant := netdUplinkGrant{
			ID:         id,
			ProfileID:  req.ProfileID,
			SocketPath: filepath.Join("/tmp", "uplinks", id, "uplink.sock"),
			AllowHosts: req.AllowHosts,
			AllowCIDRs: req.AllowCIDRs,
			RejectQUIC: req.RejectQUIC,
			CreatedAt:  time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		}
		if req.TTLSeconds > 0 {
			grant.ExpiresAt = grant.CreatedAt.Add(time.Duration(req.TTLSeconds) * time.Second)
		}
		mu.Lock()
		uplinks[id] = grant
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(grant)
	})
	mux.HandleFunc("GET /v1/uplinks", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		list := make([]netdUplinkGrant, 0, len(uplinks))
		for _, g := range uplinks {
			list = append(list, g)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"uplinks": list})
	})
	mux.HandleFunc("DELETE /v1/uplinks/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		_, existed := uplinks[id]
		delete(uplinks, id)
		mu.Unlock()
		if !existed {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": "SW_NET_NOT_FOUND", "message": "uplink not found"},
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(netdRevokeUplinkResponse{Revoked: true, UplinkID: id})
	})

	sock := startFakeNetdUnixServer(t, mux)

	// 1. Create (JSON output)
	var out bytes.Buffer
	opts := &globalOptions{format: output.JSON}
	cmd := newVPNCommand(opts, daemonPaths{})
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{
		"uplink", "create",
		"--profile", "corp",
		"--id", "ul-test-1",
		"--allow-host", "*.corp.example",
		"--allow-cidr", "10.20.0.0/16",
		"--ttl", "120",
		"--reject-quic",
		"--socket", sock,
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("uplink create: %v (out=%s)", err, out.String())
	}
	var created netdUplinkGrant
	if err := json.Unmarshal(out.Bytes(), &created); err != nil {
		t.Fatalf("decode create output: %v (raw=%s)", err, out.String())
	}
	if created.ID != "ul-test-1" || created.ProfileID != "corp" || !created.RejectQUIC {
		t.Fatalf("unexpected created grant: %+v", created)
	}
	if len(created.AllowHosts) != 1 || created.AllowHosts[0] != "*.corp.example" {
		t.Fatalf("unexpected allow_hosts: %v", created.AllowHosts)
	}

	// 2. List (table output)
	out.Reset()
	tableOpts := &globalOptions{format: output.Table}
	listCmd := newVPNCommand(tableOpts, daemonPaths{})
	listCmd.SetOut(&out)
	listCmd.SetErr(&out)
	listCmd.SetArgs([]string{"uplink", "list", "--socket", sock})
	if err := listCmd.Execute(); err != nil {
		t.Fatalf("uplink list: %v", err)
	}
	if !strings.Contains(out.String(), "ul-test-1") || !strings.Contains(out.String(), "*.corp.example") {
		t.Fatalf("unexpected table output:\n%s", out.String())
	}

	// 3. Revoke (JSON output)
	out.Reset()
	revokeCmd := newVPNCommand(opts, daemonPaths{})
	revokeCmd.SetOut(&out)
	revokeCmd.SetErr(&out)
	revokeCmd.SetArgs([]string{"uplink", "revoke", "ul-test-1", "--socket", sock})
	if err := revokeCmd.Execute(); err != nil {
		t.Fatalf("uplink revoke: %v (out=%s)", err, out.String())
	}
	var revoked netdRevokeUplinkResponse
	if err := json.Unmarshal(out.Bytes(), &revoked); err != nil {
		t.Fatalf("decode revoke output: %v", err)
	}
	if !revoked.Revoked || revoked.UplinkID != "ul-test-1" {
		t.Fatalf("unexpected revoke response: %+v", revoked)
	}

	// 4. List after revoke (empty table message)
	out.Reset()
	listEmptyCmd := newVPNCommand(tableOpts, daemonPaths{})
	listEmptyCmd.SetOut(&out)
	listEmptyCmd.SetErr(&out)
	listEmptyCmd.SetArgs([]string{"uplink", "list", "--socket", sock})
	if err := listEmptyCmd.Execute(); err != nil {
		t.Fatalf("uplink list empty: %v", err)
	}
	if !strings.Contains(out.String(), "No active uplinks.") {
		t.Fatalf("expected empty uplinks message, got: %q", out.String())
	}
}

func TestFetchMultiVPNProfilesFallsBackToNetdStatusOn404(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/vpns", func(w http.ResponseWriter, _ *http.Request) {
		http.NotFound(w, nil)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"profiles": []map[string]any{
				{
					"meta": map[string]any{
						"id":      "corp-wg",
						"driver":  "wireguard",
						"domains": []string{"corp.example"},
						"routes":  []string{"10.99.0.0/16"},
						"config": map[string]any{
							"compat_enabled":      true,
							"compat_default":      true,
							"compat_routing_mode": "split_gateway",
						},
					},
					"state": "connected",
				},
			},
		})
	})

	sock := startFakeNetdUnixServer(t, mux)
	profiles, err := fetchMultiVPNProfiles(context.Background(), sock)
	if err != nil {
		t.Fatalf("fetchMultiVPNProfiles fallback: %v", err)
	}
	if len(profiles) != 1 || profiles[0].ID != "corp-wg" || profiles[0].State != "connected" || !profiles[0].Default {
		t.Fatalf("unexpected fallback profiles: %+v", profiles)
	}
}
