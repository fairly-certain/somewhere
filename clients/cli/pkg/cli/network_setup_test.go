package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

func networkFixture(t *testing.T, mutate func(map[string]any)) *twelveVerbFakeDaemon {
	t.Helper()
	f := startTwelveVerbFakeDaemon(t)
	f.registerStrictSchema(t, capabilityEnroll, "idempotent_write", map[string]any{
		"type": "object", "properties": map[string]any{
			"peer": map[string]any{"type": "string"}, "roles": map[string]any{"type": "array"},
			"identity": map[string]any{"type": "string"}, "selection": map[string]any{"type": "object"},
		},
	})
	f.opResult = map[string]any{"peer": map[string]any{"daemon": "dmn_linux"}}
	mux := f.server.Handler.(*http.ServeMux)
	mux.HandleFunc("GET /v1/intents/{key}", func(w http.ResponseWriter, _ *http.Request) {
		f.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "failed", "reason": "SW_UNKNOWN_KEY", "message": "Unknown key"}})
	})
	mux.HandleFunc("GET /v1/host/tailscale/status", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		enroll := func(role string) map[string]any {
			return map[string]any{
				"key": "network-setup-" + role,
				"arguments": map[string]any{
					"peer": "linux.ts.net", "roles": []string{role}, "identity": "new",
					"selection": map[string]any{"node_id": "nLinux", "local_node_id": "nMac"},
				},
			}
		}
		peer := map[string]any{"node_id": "nLinux", "dns_name": "linux.ts.net", "online": true, "state": "available", "message": "Available",
			"enroll": enroll("authority"), "catalogue_enroll": enroll("catalogue"),
			"access_request": map[string]any{"kind": "tailscale_peer", "review_only": true, "source_node_id": "nMac", "destination_node_id": "nLinux",
				"grant": map[string]any{"src": []string{"100.64.0.1"}, "dst": []string{"100.64.0.2"}, "ip": []string{"tcp:7443"}}},
		}
		if len(f.submitted) > 0 {
			peer["state"] = "connected"
			peer["daemon"] = "dmn_linux"
			peer["message"] = "Connected"
		}
		setup := map[string]any{"version": 1, "local_node_id": "nMac", "state": "ready", "message": "Choose a device", "candidates": []map[string]any{peer}}
		if mutate != nil {
			mutate(setup)
		}
		f.writeJSON(w, http.StatusOK, map[string]any{"auth_url": "SECRET_LOGIN_LINK", "network_setup": setup})
	})
	return f
}

func networkTTY(t *testing.T, answer string) {
	t.Helper()
	old := openTerminal
	t.Cleanup(func() { openTerminal = old })
	openTerminal = func() (io.ReadCloser, bool) {
		if answer == "" {
			t.Fatal("unexpected prompt")
		}
		return io.NopCloser(strings.NewReader(answer + "\n")), true
	}
	t.Setenv("SOMEWHERE_NON_INTERACTIVE", "")
}

func TestNetworkSetupReadOnly(t *testing.T) {
	networkTTY(t, "")
	f := networkFixture(t, nil)
	for _, flags := range [][]string{{"--status"}, {"--non-interactive"}, {"--peer", "LINUX.TS.NET.", "-o", "json"}, {"--peer", "nLinux", "-o", "yaml"}} {
		out, stderr, err := f.run(nil, append([]string{"network", "setup"}, flags...)...)
		if err != nil || !strings.Contains(out, "linux.ts.net") || strings.Contains(out+stderr, "SECRET_LOGIN_LINK") ||
			strings.Contains(out, "network-setup-") || strings.Contains(out, "100.64.0.1") {
			t.Fatalf("%v: %s %s %v", flags, out, stderr, err)
		}
	}
	out, _, err := f.run(nil, "network", "setup", "--peer", "nLinux", "--request-access")
	var request networkAccessRequest
	if err != nil || json.Unmarshal([]byte(out), &request) != nil || !request.ReviewOnly || !strings.Contains(out, "tcp:7443") || strings.Contains(out, "auth_url") {
		t.Fatalf("bad review request: %s %v", out, err)
	}
	for _, args := range [][]string{{"doctor"}, {"doctor", "-o", "json"}} {
		out, stderr, err := f.run(nil, args...)
		if err != nil || !strings.Contains(out, "sw network setup") || strings.Contains(out+stderr, "linux.ts.net") || strings.Contains(out+stderr, "SECRET_LOGIN_LINK") {
			t.Fatalf("doctor: %s %s %v", out, stderr, err)
		}
	}
	if len(f.submitted) != 0 {
		t.Fatalf("unexpected writes: %v", f.submitted)
	}
}

func TestNetworkSetupApprovesOnlySelectedDirectionAndRefreshes(t *testing.T) {
	for _, role := range []string{"authority", "catalogue"} {
		t.Run(role, func(t *testing.T) {
			networkTTY(t, "y")
			f := networkFixture(t, nil)
			args := []string{"network", "setup", "--peer", "nLinux"}
			prompt := "source of fleet information"
			if role == "catalogue" {
				args = append(args, "--allow-catalogue")
				prompt = "read fleet information"
			}
			out, stderr, err := f.run(nil, args...)
			if err != nil || !strings.Contains(stderr, prompt) || !strings.Contains(stderr, "private previews and tunnels") || !strings.Contains(out, "Connected") || len(f.submitted) != 1 {
				t.Fatalf("connect: %s %s %v (%v)", out, stderr, err, f.submitted)
			}
			in := f.submitted[0]
			if in.Key != "network-setup-"+role || in.Capability != capabilityEnroll || in.Arguments["roles"].([]any)[0] != role || in.Arguments["selection"].(map[string]any)["node_id"] != "nLinux" {
				t.Errorf("bad intent: %+v", in)
			}
			_, _, err = f.run(nil, args...)
			if err != nil || len(f.submitted) != 1 {
				t.Errorf("repeat enrollment: %v %+v", err, f.submitted)
			}
		})
	}
}

func TestNetworkSetupRejectsStaleAndUnknown(t *testing.T) {
	networkTTY(t, "")
	for _, change := range []func(map[string]any){
		func(s map[string]any) { s["local_node_id"] = "different" },
		func(s map[string]any) { s["state"] = "no_peers" },
		func(s map[string]any) { s["candidates"].([]map[string]any)[0]["state"] = "blocked" },
		func(s map[string]any) { s["candidates"].([]map[string]any)[0]["online"] = false },
		func(s map[string]any) {
			p := s["candidates"].([]map[string]any)[0]
			p["enroll"] = p["catalogue_enroll"]
		},
	} {
		f := networkFixture(t, change)
		if _, _, err := f.run(nil, "network", "setup"); err != nil || len(f.submitted) != 0 {
			t.Fatalf("expected read only: %v", err)
		}
	}
	f := networkFixture(t, func(s map[string]any) { s["version"] = 2 })
	out, _, err := f.run(nil, "network", "setup", "-o", "json")
	if err == nil || !strings.Contains(out, "SW_NETWORK_SETUP_UNAVAILABLE") {
		t.Fatalf("unsupported: %s %v", out, err)
	}
}

func TestNetworkSetupCoexistsWithNetworkVerify(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerDynamicExtensionOnFake(t, f, "network.verify.v1", []string{"network", "verify"}, map[string]any{"type": "object"})
	args := []string{"network", "--help"}
	out, _, err := f.runWithDeps(Dependencies{MountRegistry: true, RegistryCachePath: f.cachePath, StartupArgs: args}, args...)
	if err != nil || !strings.Contains(out, "verify") || !strings.Contains(out, "setup") {
		t.Fatalf("network help: %s %v", out, err)
	}
}

func TestNetworkSetupChecksSelectionAfterPrompt(t *testing.T) {
	for _, changed := range []bool{false, true} {
		networkTTY(t, "yes")
		reads := 0
		f := networkFixture(t, func(s map[string]any) {
			reads++
			if reads < 2 {
				return
			}
			if changed {
				s["local_node_id"] = "different-account"
			}
			c := s["candidates"].([]map[string]any)[0]
			c["enroll"].(map[string]any)["key"] = "network-setup-refreshed"
		})
		_, _, err := f.run(nil, "network", "setup")
		if changed {
			if err == nil || len(f.submitted) != 0 {
				t.Fatalf("stale selection submitted: %v %v", f.submitted, err)
			}
		} else if err != nil || len(f.submitted) != 1 || f.submitted[0].Key != "network-setup-refreshed" {
			t.Fatalf("refreshed key not used: %v %v", f.submitted, err)
		}
	}
}

func TestNetworkSetupDeclinesPersistentApproval(t *testing.T) {
	networkTTY(t, "a\ny")
	f := networkFixture(t, nil)
	f.enableCapability(answerCapability)
	f.views["decisions"] = []map[string]any{{
		"operation": "op_enroll", "answer_key": "attempt-1", "summary": "Trust Linux",
		"replies": []string{"once", "reject", "always"}, "save_pattern": "enroll every device",
	}}
	sent := make(chan string, 1)
	mux := f.server.Handler.(*http.ServeMux)
	mux.HandleFunc("POST /v1/operations/op_enroll/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		_ = json.NewDecoder(r.Body).Decode(&in)
		reply, _ := in.Arguments["reply"].(string)
		sent <- reply
		f.writeJSON(w, http.StatusAccepted, map[string]any{})
	})
	var out bytes.Buffer
	cmd := &cobra.Command{Use: "setup"}
	cmd.SetContext(t.Context())
	cmd.SetErr(&out)
	if err := askInTerminalWithSave(cmd, newDaemonClient(f.socket), contract.Operation{ID: "op_enroll", Capability: capabilityEnroll}, "attempt-1", false); err != nil {
		t.Fatal(err)
	}
	if reply := <-sent; reply != "once" || !strings.Contains(out.String(), "Trust Linux") || strings.Contains(out.String(), "always") {
		t.Fatalf("unexpected approval %q: %s", reply, out.String())
	}
}
