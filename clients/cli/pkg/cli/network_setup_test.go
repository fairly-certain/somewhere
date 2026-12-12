package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestNetworkSetupExplainsDeclinedAndUnavailableDevices(t *testing.T) {
	for _, code := range []string{"SW_DECISION_REJECTED", "SW_PEER_HELLO", "SW_PEER_HELLO_TIMEOUT"} {
		original := clierror.New(code, "internal detail").WithHint("internal hint").
			WithOperation("op_test").WithCause(errors.New("internal detail"))
		var got *clierror.Error
		if !errors.As(networkSetupError("mac.example", original), &got) || got.Code != code || got.Operation != "op_test" || !strings.Contains(got.Message, "mac.example") ||
			strings.Contains(got.Error(), "internal") || strings.Contains(got.Hint, "Tailscale") != (code != "SW_DECISION_REJECTED") {
			t.Fatalf("%s: unexpected setup failure: %v", code, got)
		}
	}
	other := clierror.New("SW_PEER_IDENTITY", "identity mismatch")
	if !errors.Is(networkSetupError("mac.example", other), other) {
		t.Fatal("identity refusal must reach the caller unchanged")
	}
}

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

func networkTTY(t *testing.T, answer string, next ...string) {
	t.Helper()
	old := openTerminal
	t.Cleanup(func() { openTerminal = old })
	openTerminal = func() (io.ReadCloser, bool) {
		if answer == "" {
			t.Fatal("unexpected prompt")
		}
		input := strings.NewReader(answer + "\n")
		if len(next) > 0 {
			answer, next = next[0], next[1:]
		}
		return io.NopCloser(input), true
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

// Route the first submission through a real wait event. The daemon offers a
// persistent grant and its generic summary echoes the internal capability.
func networkApprovalWait(f *twelveVerbFakeDaemon, change func(*contract.Operation)) <-chan string {
	id := twelveVerbOperationID(1)
	f.enableCapability(answerCapability)
	f.intentHook = func(contract.Intent) (contract.OperationState, map[string]any) {
		return contract.OperationStateWaiting, nil
	}
	f.views["decisions"] = []map[string]any{{
		"operation": id, "answer_key": "attempt-1", "summary": capabilityEnroll + ".",
		"replies": []string{"once", "reject", "always"}, "save_pattern": "enroll every device",
	}}
	sent := make(chan string, 1)
	mux := f.server.Handler.(*http.ServeMux)
	mux.HandleFunc("GET /v1/operations/"+id+"/events", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		op := f.opOutcomes[id]
		if op.State == contract.OperationStateWaiting {
			op.Arguments = &f.submitted[0].Arguments
			if change != nil {
				change(&op)
			}
			f.opOutcomes[id] = op
			_, _ = fmt.Fprintf(w, "id: c1\nevent: admitted\ndata: {\"kind\":\"admitted\",\"intent\":\"wait\",\"subjects\":[{\"subject\":\"attempt:%s/attempt-1\"}]}\n\n", id)
			return
		}
		_, _ = io.WriteString(w, "id: c2\nevent: settled\ndata: {}\n\n")
	})
	mux.HandleFunc("POST /v1/operations/"+id+"/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		_ = json.NewDecoder(r.Body).Decode(&in)
		reply, _ := in.Arguments["reply"].(string)
		sent <- reply
		f.mu.Lock()
		f.opOutcomes[id] = contract.Operation{ID: id, Capability: capabilityEnroll, State: contract.OperationStateSucceeded, Result: &f.opResult}
		f.mu.Unlock()
		f.writeJSON(w, http.StatusAccepted, map[string]any{})
	})
	return sent
}

func TestNetworkSetupDeclinesPersistentApproval(t *testing.T) {
	for _, tc := range []struct {
		role, review string
	}{
		{"authority", "This computer will trust linux.ts.net for fleet information"},
		{"catalogue", "linux.ts.net will be able to read this computer's fleet information"},
	} {
		t.Run(tc.role, func(t *testing.T) {
			networkTTY(t, "y", "a\ny")
			f := networkFixture(t, nil)
			sent := networkApprovalWait(f, nil)
			args := []string{"network", "setup", "--peer", "nLinux"}
			if tc.role == "catalogue" {
				args = append(args, "--allow-catalogue")
			}
			stdout, stderr, err := f.run(nil, args...)
			if err != nil || len(sent) != 1 || <-sent != "once" || !strings.Contains(stderr, tc.review) ||
				!strings.Contains(stderr, "Approve this connection? [y/N]") || strings.Contains(stdout+stderr, capabilityEnroll) ||
				strings.Contains(stderr, "always") || strings.Contains(stderr, "enroll every device") {
				t.Fatalf("unexpected approval: %s %s %v", stdout, stderr, err)
			}
		})
	}
}

func TestNetworkSetupRejectsUnrelatedApproval(t *testing.T) {
	for _, change := range []func(*contract.Operation){
		func(op *contract.Operation) { op.ID = "op_child" },
		func(op *contract.Operation) { op.Capability = "machine.start.v1" },
		func(op *contract.Operation) { (*op.Arguments)["peer"] = "other.ts.net" },
	} {
		networkTTY(t, "y", "")
		f := networkFixture(t, nil)
		sent := networkApprovalWait(f, change)
		_, stderr, err := f.run(nil, "network", "setup", "--peer", "nLinux")
		if err == nil || len(sent) != 0 || !strings.Contains(err.Error(), "SW_NETWORK_INTERACTION_UNEXPECTED") {
			t.Fatalf("unexpected approval: %s %v", stderr, err)
		}
	}
}
