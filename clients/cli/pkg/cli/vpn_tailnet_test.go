package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestRunTailnetCheckDetectsUnapprovedPrefixAndRuleDrift(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "settings.json")
	data := `{"hostname":"forge-gateway","gateway":{"username":"someone","routes":["192.0.2.0/24"],"dns_server":"192.0.2.53","dns_domains":["work.test"],"proxy_domains":["tools.work.test"],"prefer_domains":["work.test"],"synthetic_prefix":"198.19.0.0/16"}}`
	if err := os.WriteFile(settings, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(dir, "rules.yaml")
	rulesYAML := "rules:\n  - name: tools.work.test\n    policy: strict\n    why: private\n  - name: work.test\n    policy: prefer-vpn\n    why: public\n"
	if err := os.WriteFile(rules, []byte(rulesYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	okRunner := &runner.Keyed{Replies: map[string]runner.KeyedReply{
		"tailscale status --json": runner.Stdout(`{"Peer":{"k1":{"HostName":"forge-gateway","PrimaryRoutes":["198.19.0.0/16"]}}}`),
	}}
	okReport, err := runTailnetCheck(context.Background(), okRunner, settings, rules)
	if err != nil {
		t.Fatal(err)
	}
	if !okReport.OK || len(okReport.Problems) != 0 {
		t.Fatalf("expected clean report, got %+v", okReport)
	}

	driftRunner := &runner.Keyed{Replies: map[string]runner.KeyedReply{
		"tailscale status --json": runner.Stdout(`{"Peer":{"k1":{"HostName":"forge-gateway","PrimaryRoutes":["198.19.0.0/24"]}}}`),
	}}
	driftRules := filepath.Join(dir, "rules-drift.yaml")
	if err := os.WriteFile(driftRules, []byte(rulesYAML+"  - name: extra.work.test\n    why: added\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	drift, err := runTailnetCheck(context.Background(), driftRunner, settings, driftRules)
	if err != nil {
		t.Fatal(err)
	}
	if drift.OK || len(drift.UnapprovedRoutes) != 1 || drift.UnapprovedRoutes[0] != "198.19.0.0/16" || len(drift.RuleDiff) != 1 {
		t.Fatalf("unexpected drift report: %+v", drift)
	}
	if !strings.Contains(strings.Join(drift.Hints, "\n"), "admin/acls/file") {
		t.Fatalf("missing ACL hint: %v", drift.Hints)
	}
}

func TestRunTailnetSyncValidatesDryRunAndAppliesWithETag(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("tskey-policy-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noTestsFile := filepath.Join(dir, "no-tests.hujson")
	if err := os.WriteFile(noTestsFile, []byte(`{"grants":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(dir, "policy.hujson")
	newPolicy := `// updated policy
{
  "grants": [{"src": ["*"], "dst": ["198.19.0.0/16"], "ip": ["*"]}],
  "tests": [{"src": "dev@example.com", "accept": ["198.19.0.1:443"]}],
}
`
	if err := os.WriteFile(policyFile, []byte(newPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/acl":
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(`{"grants":[],"tests":[{"src":"a","accept":["1.1.1.1:443"]}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/acl/validate":
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/acl":
			posts++
			if r.Header.Get("If-Match") != `"v1"` {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			w.Header().Set("ETag", `"v2"`)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Policy without "tests" must be refused before any network call.
	if _, err := runTailnetSync(context.Background(), tailnetSyncOptions{
		PolicyFile: noTestsFile,
		TokenFile:  tokenFile,
		APIBase:    server.URL,
		HTTPClient: server.Client(),
	}); err == nil || !strings.Contains(err.Error(), "tests") {
		t.Fatalf("expected missing tests refusal, got %v", err)
	}

	// Dry-run validates and detects diff without mutating Tailscale.
	dry, err := runTailnetSync(context.Background(), tailnetSyncOptions{
		PolicyFile: policyFile,
		TokenFile:  tokenFile,
		APIBase:    server.URL,
		HTTPClient: server.Client(),
		Apply:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dry.Validated || !dry.Changed || dry.Applied || posts != 0 {
		t.Fatalf("unexpected dry-run report=%+v posts=%d", dry, posts)
	}

	// Explicit --apply updates with If-Match ETag.
	applied, err := runTailnetSync(context.Background(), tailnetSyncOptions{
		PolicyFile: policyFile,
		TokenFile:  tokenFile,
		APIBase:    server.URL,
		HTTPClient: server.Client(),
		Apply:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !applied.Applied || applied.PreviousETag != `"v1"` || applied.ETag != `"v2"` || posts != 1 {
		t.Fatalf("unexpected applied report=%+v posts=%d", applied, posts)
	}
}
