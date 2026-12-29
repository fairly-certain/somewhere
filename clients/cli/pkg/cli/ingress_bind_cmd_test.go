package cli

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func registerIngressBindCapabilities(t *testing.T, f *twelveVerbFakeDaemon) {
	t.Helper()
	for _, capName := range []string{
		capability.IngressBindV1,
		capability.IngressRebindV1,
		capability.IngressUnbindV1,
		capability.IngressBindingsObserveV1,
		capability.IngressWitnessV1,
	} {
		f.enableCapability(capName)
	}
}

func TestIngressBindUnbindAndBindingsCommands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressBindCapabilities(t, f)

	f.opResult = map[string]any{
		"binding": map[string]any{
			"binding_id":           "bind_123",
			"consumer_scope":       "frontend-app",
			"consumer_generation":  "gen_2",
			"machine":              "backend-1",
			"service":              "api",
			"target_port":          8080,
			"listen_port":          9080,
			"listen_url":           "http://127.0.0.1:9080/",
			"mode":                 "pin",
			"pinned_incarnation":   "inc-42",
			"observed_incarnation": "inc-42",
			"shared_target":        true,
			"consumer_count":       3,
			"tap_enabled":          true,
			"fixture_ref":          "fixtures/api",
			"wiretap_session_id":   "wt-1",
			"status":               "active",
		},
		"rows": []map[string]any{},
	}

	out, _, err := f.run(
		nil,
		"ingress", "bind", "backend-1", "api",
		"--consumer", "frontend-app",
		"--consumer-generation", "gen_2",
		"--mode", "pin",
		"--port", "8080",
		"--listen-port", "9080",
		"--ttl", "5m",
		"--tap",
		"--fixture-ref", "fixtures/api",
		"--wiretap-session", "wt-1",
	)
	if err != nil {
		t.Fatalf("ingress bind failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressBindV1 {
		t.Fatalf("expected ingress.bind.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["machine"] != "backend-1" || args["service"] != "api" || args["consumer_scope"] != "frontend-app" ||
		args["mode"] != "pin" || args["tap"] != true || args["ttl_seconds"] != float64(300) ||
		args["port"] != float64(8080) || args["listen_port"] != float64(9080) ||
		args["fixture_ref"] != "fixtures/api" || args["wiretap_session_id"] != "wt-1" {
		t.Fatalf("unexpected bind args: %+v", args)
	}
	for _, want := range []string{"bind_123", "http://127.0.0.1:9080/", "pin", "inc-42", "yes (3 consumers)", "Witness:     sw ingress witness bind_123", "Unbind:      sw ingress unbind bind_123"} {
		if !strings.Contains(out, want) {
			t.Fatalf("bind output missing %q:\n%s", want, out)
		}
	}

	jsonOut, _, err := f.run(nil, "ingress", "bind", "backend-1", "api", "--json")
	if err != nil {
		t.Fatalf("ingress bind --json failed: %v", err)
	}
	var bindRes ingressBindResult
	if err := json.Unmarshal([]byte(jsonOut), &bindRes); err != nil {
		t.Fatalf("invalid bind JSON: %v\n%s", err, jsonOut)
	}
	if bindRes.Binding == nil || bindRes.Binding.BindingID != "bind_123" {
		t.Fatalf("unexpected bind JSON payload: %+v", bindRes)
	}

	// Reject malformed bind response missing binding_id or listen_url.
	f.opResult = map[string]any{"binding": map[string]any{"machine": "backend-1", "service": "api"}}
	if _, _, err := f.run(nil, "ingress", "bind", "backend-1", "api"); err == nil {
		t.Fatal("expected error for malformed bind response missing binding_id and listen_url")
	}

	// Reject "--" in service name, bad mode, privileged ports, and out-of-range TTL.
	for _, badArgs := range [][]string{
		{"ingress", "bind", "backend-1", "api--v1"},
		{"ingress", "bind", "backend-1", "api", "--mode", "sticky"},
		{"ingress", "bind", "backend-1", "api", "--port", "80"},
		{"ingress", "bind", "backend-1", "api", "--listen-port", "443"},
		{"ingress", "bind", "backend-1", "api", "--ttl", "10s"},
	} {
		if _, _, err := f.run(nil, badArgs...); err == nil {
			t.Fatalf("expected validation error for %v", badArgs)
		}
	}

	// Bindings view listing.
	f.views["bindings"] = []map[string]any{
		{"current": map[string]any{
			"binding_id":           "bind_123",
			"consumer_scope":       "frontend-app",
			"machine":              "backend-1",
			"service":              "api",
			"target_port":          8080,
			"listen_url":           "http://127.0.0.1:9080/",
			"mode":                 "pin",
			"observed_incarnation": "inc-42",
			"shared_target":        true,
			"consumer_count":       2,
			"status":               "incarnation_mismatch",
			"last_error":           "target incarnation changed",
		}},
	}
	listOut, _, err := f.run(nil, "ingress", "bindings")
	if err != nil {
		t.Fatalf("ingress bindings failed: %v", err)
	}
	for _, want := range []string{"BINDING", "CONSUMER", "TARGET", "MODE", "INCARNATION", "SHARED", "LISTEN URL", "STATUS", "bind_123", "yes(2)", "incarnation_mismatch (target incarnation changed)"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("bindings output missing %q:\n%s", want, listOut)
		}
	}

	// Bindings --refresh submits ingress.bindings.observe.v1.
	f.opResult = map[string]any{
		"authority": "local",
		"rows": []map[string]any{
			{
				"binding_id": "bind_refreshed",
				"machine":    "backend-2",
				"service":    "auth",
				"listen_url": "http://127.0.0.1:9081/",
				"mode":       "follow",
				"status":     "active",
			},
		},
	}
	refOut, _, err := f.run(nil, "ingress", "bindings", "--refresh")
	if err != nil {
		t.Fatalf("ingress bindings --refresh failed: %v", err)
	}
	if !strings.Contains(refOut, "bind_refreshed") {
		t.Fatalf("refreshed bindings missing row:\n%s", refOut)
	}

	// Unbind strict decode and success.
	f.opResult = map[string]any{"binding_id": "bind_123", "unbound": true, "rows": []map[string]any{}}
	unbindOut, _, err := f.run(nil, "ingress", "unbind", "bind_123")
	if err != nil {
		t.Fatalf("ingress unbind failed: %v", err)
	}
	if !strings.Contains(unbindOut, "bind_123: removed") {
		t.Fatalf("unexpected unbind output: %q", unbindOut)
	}
	f.opResult = map[string]any{"unbound": true}
	if _, _, err := f.run(nil, "ingress", "unbind", "bind_123"); err == nil {
		t.Fatal("expected error for malformed unbind response missing binding_id")
	}
}

func TestIngressWitnessAndStrictExit(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressBindCapabilities(t, f)

	f.opResult = map[string]any{
		"binding_id":             "bind_123",
		"target_endpoint":        "backend-1/api:8080",
		"epistemic_status":       "independently_confirmed",
		"observed_incarnation":   "inc-42",
		"incarnation_match":      true,
		"expected_revision":      "rev-7",
		"responding_revision":    "rev-7",
		"revision_match":         true,
		"probe_status":           200,
		"shared_target":          true,
		"consumer_count":         2,
		"fixture_ref":            "fixtures/api",
		"responding_fixture_ref": "fixtures/api",
		"fixture_match":          true,
		"wiretap_session_id":     "wt-9",
		"request_nonce":          "nonce-1",
		"source":                 "probe",
		"observed_at":            "2026-12-27T12:00:00Z",
		"tap_recent": []map[string]any{
			{"at": "2026-12-27T12:00:00Z", "method": "GET", "path": "/health", "status": 200, "latency_ms": 4, "witness_nonce": "wn-1"},
		},
	}

	out, _, err := f.run(
		nil,
		"ingress", "witness", "bind_123",
		"--probe-path", "/health",
		"--expected-revision", "rev-7",
		"--fixture-ref", "fixtures/api",
		"--wiretap-session", "wt-9",
		"--strict",
	)
	if err != nil {
		t.Fatalf("strict witness confirmed should succeed, got %v", err)
	}
	if f.submitted[0].Arguments["wiretap_session_id"] != "wt-9" {
		t.Fatalf("expected wiretap_session_id in witness args, got %+v", f.submitted[0].Arguments)
	}
	for _, want := range []string{"independently_confirmed", "backend-1/api:8080", "match", "yes (2 consumers)", "fixtures/api", "Fixture observed:  fixtures/api", "Fixture match:     match", "wt-9", "GET /health -> 200 (4ms)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("witness output missing %q:\n%s", want, out)
		}
	}

	jsonOut, _, err := f.run(nil, "ingress", "witness", "bind_123", "--json")
	if err != nil {
		t.Fatalf("witness --json failed: %v", err)
	}
	var decoded ingressWitness
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("decode witness JSON: %v\n%s", err, jsonOut)
	}
	if decoded.RespondingFixtureRef != "fixtures/api" || decoded.FixtureMatch == nil || !*decoded.FixtureMatch {
		t.Fatalf("unexpected fixture fields in witness JSON: %+v", decoded)
	}
	if len(decoded.TapRecent) != 1 || decoded.TapRecent[0].WitnessNonce != "wn-1" {
		t.Fatalf("expected tap_recent witness_nonce wn-1, got %+v", decoded.TapRecent)
	}

	// --no-probe sends probe=false.
	if _, _, err := f.run(nil, "ingress", "witness", "backend-1", "api", "--no-probe"); err != nil {
		t.Fatalf("witness --no-probe failed: %v", err)
	}
	if f.submitted[2].Arguments["probe"] != false {
		t.Fatalf("expected probe=false for --no-probe, got %+v", f.submitted[2].Arguments)
	}

	// Two-arg form (machine + service) rejects "--".
	if _, _, err := f.run(nil, "ingress", "witness", "backend-1", "api--v1"); err == nil {
		t.Fatal("expected rejection of '--' in witness service arg")
	}

	// Strict fails on unknown epistemic_status, incarnation_match=false, revision_match=false,
	// fixture_match=false, and non-2xx probe_status.
	for _, tc := range []struct {
		name    string
		witness map[string]any
	}{
		{
			name:    "unknown status",
			witness: map[string]any{"epistemic_status": "unknown", "incarnation_match": true, "revision_match": true},
		},
		{
			name:    "incarnation mismatch",
			witness: map[string]any{"epistemic_status": "independently_confirmed", "incarnation_match": false, "revision_match": true},
		},
		{
			name:    "revision mismatch",
			witness: map[string]any{"epistemic_status": "independently_confirmed", "incarnation_match": true, "revision_match": false},
		},
		{
			name:    "fixture mismatch",
			witness: map[string]any{"epistemic_status": "independently_confirmed", "incarnation_match": true, "revision_match": true, "fixture_match": false, "probe_status": 200},
		},
		{
			name:    "probe http 500",
			witness: map[string]any{"epistemic_status": "independently_confirmed", "incarnation_match": true, "revision_match": true, "fixture_match": true, "probe_status": 500},
		},
	} {
		f.opResult = tc.witness
		if _, _, err := f.run(nil, "ingress", "witness", "backend-1", "api", "--strict"); err == nil {
			t.Fatalf("%s: expected --strict failure", tc.name)
		}
	}

	// Malformed witness response missing epistemic_status fails loudly.
	f.opResult = map[string]any{"binding_id": "bind_123"}
	if _, _, err := f.run(nil, "ingress", "witness", "bind_123"); err == nil {
		t.Fatal("expected error for malformed witness response missing epistemic_status")
	}
}

func TestIngressWitnessBindingNotFoundHint(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressBindCapabilities(t, f)
	f.intentHook = func(_ contract.Intent) (contract.OperationState, map[string]any) {
		return contract.OperationStateFailed, map[string]any{
			"error": map[string]any{
				"code":    "failed",
				"reason":  "SW_BINDING_NOT_FOUND",
				"message": "binding bnd_missing does not exist",
			},
		}
	}

	const wantHint = "Run 'sw ingress bindings' to list active bindings, 'sw ingress bind <machine> <service>' to create one, or 'sw ingress witness <machine> <service>' to probe an endpoint directly."

	_, _, err := f.run(nil, "ingress", "witness", "bnd_missing")
	if err == nil {
		t.Fatal("expected SW_BINDING_NOT_FOUND error")
	}
	var ce *clierror.Error
	if !errors.As(err, &ce) || ce.Code != "SW_BINDING_NOT_FOUND" {
		t.Fatalf("expected SW_BINDING_NOT_FOUND, got %v", err)
	}
	if !strings.Contains(ce.Hint, wantHint) || !strings.Contains(ce.Error(), wantHint) {
		t.Fatalf("expected hint %q in error, got %q", wantHint, ce.Error())
	}

	jsonOut, _, err := f.run(nil, "ingress", "witness", "bnd_missing", "--json")
	if err == nil {
		t.Fatal("expected SW_BINDING_NOT_FOUND error with --json")
	}
	var envelope struct {
		Error struct {
			Reason string `json:"reason"`
			Hint   string `json:"hint"`
		} `json:"error"`
	}
	if decodeErr := json.Unmarshal([]byte(jsonOut), &envelope); decodeErr != nil {
		t.Fatalf("invalid --json error output: %v\n%s", decodeErr, jsonOut)
	}
	if envelope.Error.Reason != "SW_BINDING_NOT_FOUND" || envelope.Error.Hint != wantHint {
		t.Fatalf("unexpected --json error payload: %+v\nraw:\n%s", envelope, jsonOut)
	}
}

func TestIngressRebindCommand(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressBindCapabilities(t, f)

	f.opResult = map[string]any{
		"binding": map[string]any{
			"binding_id":           "bnd_1",
			"machine":              "backend-1",
			"service":              "api",
			"listen_port":          9080,
			"listen_url":           "http://127.0.0.1:9080/",
			"mode":                 "follow",
			"pinned_incarnation":   "inc-v2",
			"observed_incarnation": "inc-v2",
			"status":               "active",
		},
		"rows": []map[string]any{},
	}

	out, _, err := f.run(
		nil,
		"ingress", "rebind", "bnd_1",
		"--expected-incarnation", "inc-v2",
		"--mode", "follow",
		"--tap=false",
		"--ttl", "7200",
	)
	if err != nil {
		t.Fatalf("ingress rebind failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressRebindV1 {
		t.Fatalf("expected ingress.rebind.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["binding_id"] != "bnd_1" ||
		args["expected_incarnation"] != "inc-v2" ||
		args["mode"] != "follow" ||
		args["tap"] != false ||
		args["ttl_seconds"] != float64(7200) {
		t.Fatalf("unexpected rebind args: %+v", args)
	}
	for _, want := range []string{"bnd_1", "http://127.0.0.1:9080/", "follow", "inc-v2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rebind output missing %q:\n%s", want, out)
		}
	}

	// Omitting optional flags must not send them in arguments.
	if _, _, err := f.run(nil, "ingress", "rebind", "bnd_1"); err != nil {
		t.Fatalf("minimal ingress rebind failed: %v", err)
	}
	minArgs := f.submitted[1].Arguments
	if len(minArgs) != 1 || minArgs["binding_id"] != "bnd_1" {
		t.Fatalf("expected only binding_id in minimal rebind args, got %+v", minArgs)
	}

	// --tap sets tap=true and --json decodes ingressRebindResult.
	jsonOut, _, err := f.run(nil, "ingress", "rebind", "bnd_1", "--tap", "--json")
	if err != nil {
		t.Fatalf("ingress rebind --tap --json failed: %v", err)
	}
	if f.submitted[2].Arguments["tap"] != true {
		t.Fatalf("expected tap=true, got %+v", f.submitted[2].Arguments)
	}
	var decoded ingressRebindResult
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("invalid rebind JSON: %v\n%s", err, jsonOut)
	}
	if decoded.Binding == nil || decoded.Binding.BindingID != "bnd_1" {
		t.Fatalf("unexpected rebind JSON payload: %+v", decoded)
	}

	// Validation errors.
	for _, badArgs := range [][]string{
		{"ingress", "rebind", "   "},
		{"ingress", "rebind", "bnd_1", "--mode", "sticky"},
		{"ingress", "rebind", "bnd_1", "--ttl", "30"},
		{"ingress", "rebind", "bnd_1", "--ttl", "90000"},
	} {
		if _, _, err := f.run(nil, badArgs...); err == nil {
			t.Fatalf("expected validation error for %v", badArgs)
		}
	}

	// Malformed response missing binding_id or listen_url fails loudly.
	f.opResult = map[string]any{"binding": map[string]any{"machine": "backend-1"}}
	if _, _, err := f.run(nil, "ingress", "rebind", "bnd_1"); err == nil {
		t.Fatal("expected error for malformed rebind response")
	}
}
