package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func registerIngressPersonaCapabilities(t *testing.T, f *twelveVerbFakeDaemon) {
	t.Helper()
	for _, capName := range []string{
		capability.IngressPersonasObserveV1,
		capability.IngressPersonaSetV1,
		capability.IngressPersonaClearV1,
	} {
		if _, ok := f.loadedSchemasByCap[capName]; !ok {
			t.Fatalf("expected %s in checked-in families/ingress/tests/schemas.json", capName)
		}
		f.enableCapability(capName)
	}
}

func TestIngressPersonaSetObserveAndClearCommands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressPersonaCapabilities(t, f)

	sampleBinding := map[string]any{
		"key":                "workstation/int-9709",
		"authority":          "workstation",
		"machine":            "int-9709",
		"machine_generation": "gen-1",
		"persona":            "readonly",
		"sub":                "dev-readonly-1",
		"email":              "readonly@dev.local",
		"roles":              []string{"viewer"},
		"acting_principal":   "owner@dmn_1",
		"created_at":         "2026-12-02T09:00:00Z",
		"expires_at":         "2026-12-02T13:00:00Z",
		"stale":              false,
	}

	// 1. sw ingress persona validates against families/ingress/tests/schemas.json and renders OIDC JWKS hint.
	f.opResult = map[string]any{
		"binding":     sampleBinding,
		"issuer_path": "/__sw_oidc",
		"jwks_path":   "/__sw_oidc/jwks.json",
		"key_id":      "sw-oidc-0123456789abcdef",
		"rows":        []map[string]any{sampleBinding},
	}
	stdout, _, err := f.run(nil, "ingress", "persona", "int-9709", "readonly", "--ttl", "2h")
	if err != nil {
		t.Fatalf("ingress persona failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressPersonaSetV1 {
		t.Fatalf("expected ingress.persona.set.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["machine"] != "int-9709" || args["persona"] != "readonly" || args["ttl_seconds"] != float64(7200) {
		t.Fatalf("unexpected persona set args: %+v", args)
	}
	for _, want := range []string{
		"Machine:    int-9709",
		"Persona:    readonly (sub=dev-readonly-1, roles=viewer)",
		"http://int-9709.sw.localhost:<port>/__sw_oidc/jwks.json (kid=sw-oidc-0123456789abcdef)",
		"sw ingress persona-clear int-9709",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("ingress persona output missing %q:\n%s", want, stdout)
		}
	}

	// 2. Client-side validation rejects out-of-range TTLs before daemon submission.
	for _, badArgs := range [][]string{
		{"ingress", "persona", "int-9709", "readonly", "--ttl", "30s"},
		{"ingress", "persona", "int-9709", "readonly", "--ttl", "48h"},
	} {
		if _, _, err := f.run(nil, badArgs...); err == nil {
			t.Fatalf("expected %v to fail client-side validation", badArgs)
		}
	}
	if len(f.submitted) != 1 {
		t.Fatalf("expected invalid invocations not to submit to daemon, got %d", len(f.submitted))
	}

	// 3. sw ingress personas observes catalog + active bindings (table and JSON).
	f.opResult = map[string]any{
		"authority":   "workstation",
		"issuer_path": "/__sw_oidc",
		"jwks_path":   "/__sw_oidc/jwks.json",
		"key_id":      "sw-oidc-0123456789abcdef",
		"catalog": []map[string]any{
			{
				"name":          "admin",
				"sub":           "dev-admin-1",
				"email":         "admin@dev.local",
				"roles":         []string{"admin"},
				"agent_allowed": false,
			},
			{
				"name":          "readonly",
				"sub":           "dev-readonly-1",
				"email":         "readonly@dev.local",
				"roles":         []string{"viewer"},
				"agent_allowed": true,
			},
		},
		"rows": []map[string]any{sampleBinding},
	}
	obsOut, _, err := f.run(nil, "ingress", "personas")
	if err != nil {
		t.Fatalf("ingress personas failed: %v", err)
	}
	for _, want := range []string{"sw-oidc-0123456789abcdef", "admin", "dev-admin-1", "readonly", "dev-readonly-1", "int-9709", "active"} {
		if !strings.Contains(obsOut, want) {
			t.Fatalf("ingress personas output missing %q:\n%s", want, obsOut)
		}
	}

	jsonOut, _, err := f.run(nil, "ingress", "personas", "-o", "json")
	if err != nil {
		t.Fatalf("ingress personas -o json failed: %v", err)
	}
	var decoded ingressPersonasObserved
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("invalid personas JSON: %v\n%s", err, jsonOut)
	}
	if len(decoded.Catalog) != 2 || len(decoded.Rows) != 1 || decoded.KeyID != "sw-oidc-0123456789abcdef" {
		t.Fatalf("unexpected decoded personas JSON: %+v", decoded)
	}

	// 4. sw ingress persona-clear submits ingress.persona.clear.v1 and prints confirmation.
	f.opResult = map[string]any{
		"machine": "int-9709",
		"cleared": true,
		"rows":    []map[string]any{},
	}
	clrOut, _, err := f.run(nil, "ingress", "persona-clear", "int-9709")
	if err != nil {
		t.Fatalf("ingress persona-clear failed: %v", err)
	}
	if f.submitted[len(f.submitted)-1].Capability != capability.IngressPersonaClearV1 {
		t.Fatalf("expected ingress.persona.clear.v1, got %+v", f.submitted)
	}
	if !strings.Contains(clrOut, "cleared dev persona binding for int-9709") {
		t.Fatalf("unexpected persona-clear output: %q", clrOut)
	}
}
