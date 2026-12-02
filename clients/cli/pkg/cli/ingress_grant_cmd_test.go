package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func registerIngressGrantCapabilities(t *testing.T, f *twelveVerbFakeDaemon) {
	t.Helper()
	for _, capName := range []string{
		capability.IngressGrantV1,
		capability.IngressGrantRevokeV1,
	} {
		if _, ok := f.loadedSchemasByCap[capName]; !ok {
			t.Fatalf("expected %s in checked-in families/ingress/tests/schemas.json", capName)
		}
		f.enableCapability(capName)
	}
}

func TestIngressGrantListAndRevokeCommands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressGrantCapabilities(t, f)

	sampleGrant := map[string]any{
		"key":                "workstation/grt_100_1",
		"grant_id":           "grt_100_1",
		"authority":          "workstation",
		"machine":            "int-9709",
		"machine_generation": "gen-1",
		"service":            "frontend",
		"port":               30000,
		"agent_principal":    "agent:claude/session-4a",
		"methods":            []string{"GET", "HEAD"},
		"path_prefixes":      []string{"/app"},
		"token_sha256":       "sha256:" + strings.Repeat("a", 64),
		"created_at":         "2026-12-02T01:00:00Z",
		"expires_at":         "2026-12-02T01:15:00Z",
		"stale":              false,
	}
	rawToken := "swg_" + strings.Repeat("f", 64)

	// 1. sw ingress grant validates arguments against families/ingress/tests/schemas.json and renders Redeem URL.
	f.opResult = map[string]any{
		"grant":       sampleGrant,
		"token":       rawToken,
		"redeem_path": "/__sw_grant",
		"rows":        []map[string]any{sampleGrant},
	}
	stdout, _, err := f.run(
		nil,
		"ingress", "grant", "int-9709", "frontend",
		"--agent", "agent:claude/session-4a",
		"--methods", "get,head",
		"--paths", "/app",
		"--ttl", "15m",
	)
	if err != nil {
		t.Fatalf("ingress grant failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressGrantV1 {
		t.Fatalf("expected ingress.grant.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["machine"] != "int-9709" || args["service"] != "frontend" || args["agent_principal"] != "agent:claude/session-4a" || args["ttl_seconds"] != float64(900) {
		t.Fatalf("unexpected grant args: %+v", args)
	}
	for _, want := range []string{
		"Grant ID:   grt_100_1",
		"Agent:      agent:claude/session-4a",
		"Target:     int-9709/frontend (:30000)",
		"Scope:      methods=GET,HEAD paths=/app",
		"http://int-9709.sw.localhost:30000/__sw_grant?token=" + rawToken,
		"sw ingress grant-revoke grt_100_1",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("ingress grant output missing %q:\n%s", want, stdout)
		}
	}

	// 2. Client-side validation rejects missing --agent, out-of-range TTLs, invalid methods/paths, and privileged ports.
	for _, badArgs := range [][]string{
		{"ingress", "grant", "int-9709"},
		{"ingress", "grant", "int-9709", "--agent", "agent:claude/1", "--ttl", "30s"},
		{"ingress", "grant", "int-9709", "--agent", "agent:claude/1", "--ttl", "2h"},
		{"ingress", "grant", "int-9709", "--agent", "agent:claude/1", "--methods", "TRACE"},
		{"ingress", "grant", "int-9709", "--agent", "agent:claude/1", "--paths", "app"},
		{"ingress", "grant", "int-9709", "--agent", "agent:claude/1", "--paths", "/app/../secret"},
		{"ingress", "grant", "int-9709", "--agent", "agent:claude/1", "--port", "80"},
	} {
		if _, _, err := f.run(nil, badArgs...); err == nil {
			t.Fatalf("expected %v to fail client-side validation", badArgs)
		}
	}
	if len(f.submitted) != 1 {
		t.Fatalf("expected invalid invocations not to submit to daemon, got %d submissions", len(f.submitted))
	}

	// 3. sw ingress grant -o json returns structured result including redeem_url and passes optional --persona through schema validation.
	jsonOut, _, err := f.run(
		nil,
		"ingress", "grant", "int-9709",
		"--agent", "agent:claude/session-4a",
		"--port", "30000",
		"--persona", "qa-readonly",
		"-o", "json",
	)
	if err != nil {
		t.Fatalf("ingress grant -o json failed: %v", err)
	}
	var decoded ingressGrantResult
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("invalid grant JSON: %v\n%s", err, jsonOut)
	}
	if decoded.Grant.GrantID != "grt_100_1" || decoded.Token != rawToken || decoded.RedeemURL != "http://int-9709.sw.localhost:30000/__sw_grant?token="+rawToken {
		t.Fatalf("unexpected decoded grant JSON: %+v", decoded)
	}
	if f.submitted[1].Arguments["persona"] != "qa-readonly" || f.submitted[1].Arguments["port"] != float64(30000) {
		t.Fatalf("unexpected --persona/--port args: %+v", f.submitted[1].Arguments)
	}

	// 4. sw ingress grants reads the grants View without submitting recurring ingress.grants.sweep.v1.
	f.views["grants"] = []map[string]any{{"current": sampleGrant}}
	grantsOut, _, err := f.run(nil, "ingress", "grants")
	if err != nil {
		t.Fatalf("ingress grants failed: %v", err)
	}
	for _, want := range []string{"grt_100_1", "agent:claude/session-4a", "int-9709", "frontend(:30000)", "GET,HEAD", "/app", "active"} {
		if !strings.Contains(grantsOut, want) {
			t.Fatalf("ingress grants table missing %q:\n%s", want, grantsOut)
		}
	}
	if strings.Contains(grantsOut, rawToken) {
		t.Fatalf("grants View output must never contain raw token")
	}

	// 5. sw ingress grant-revoke submits ingress.grant.revoke.v1 and confirms revocation.
	f.opResult = map[string]any{
		"grant_id": "grt_100_1",
		"revoked":  true,
		"rows":     []map[string]any{},
	}
	revOut, _, err := f.run(nil, "ingress", "grant-revoke", "grt_100_1")
	if err != nil {
		t.Fatalf("ingress grant-revoke failed: %v", err)
	}
	if len(f.submitted) != 3 || f.submitted[2].Capability != capability.IngressGrantRevokeV1 {
		t.Fatalf("expected ingress.grant.revoke.v1, got %+v", f.submitted)
	}
	if f.submitted[2].Arguments["grant_id"] != "grt_100_1" {
		t.Fatalf("unexpected grant-revoke args: %+v", f.submitted[2].Arguments)
	}
	if !strings.Contains(revOut, "revoked ingress grant grt_100_1") {
		t.Fatalf("unexpected grant-revoke output: %q", revOut)
	}
}
