package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func registerIngressShareCapabilities(t *testing.T, f *twelveVerbFakeDaemon) {
	t.Helper()
	for _, capName := range []string{
		capability.IngressShareV1,
		capability.IngressForkShareV1,
		capability.IngressRevokeV1,
	} {
		if _, ok := f.loadedSchemasByCap[capName]; !ok {
			t.Fatalf("expected %s in checked-in families/ingress/tests/schemas.json", capName)
		}
		f.enableCapability(capName)
	}
}

func TestIngressShareRevokeAndSharesCommands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressShareCapabilities(t, f)

	sampleShare := map[string]any{
		"key":                "workstation/shr_100_1",
		"share_id":           "shr_100_1",
		"authority":          "workstation",
		"machine":            "int-9709",
		"machine_generation": "gen-1",
		"service":            "frontend",
		"port":               30000,
		"provider":           "tailscale-serve",
		"scope":              "tailnet",
		"url":                "https://workstation.tail.ts.net:8443/",
		"https_port":         8443,
		"created_at":         "2026-12-01T18:00:00Z",
		"expires_at":         "2026-12-01T19:00:00Z",
		"block_dev_paths":    true,
		"stale":              false,
	}

	// 1. sw ingress share validates arguments against families/ingress/tests/schemas.json and prints URL + revoke hint.
	f.opResult = map[string]any{
		"share": sampleShare,
		"rows":  []map[string]any{sampleShare},
	}
	stdout, _, err := f.run(nil, "ingress", "share", "int-9709", "frontend", "--ttl", "30m")
	if err != nil {
		t.Fatalf("ingress share failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressShareV1 {
		t.Fatalf("expected ingress.share.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["machine"] != "int-9709" || args["service"] != "frontend" || args["ttl_seconds"] != float64(1800) || args["block_dev_paths"] != true || args["provider"] != "tailscale-serve" || args["scope"] != "tailnet" {
		t.Fatalf("unexpected share args: %+v", args)
	}
	for _, want := range []string{
		"Share ID:   shr_100_1",
		"https://workstation.tail.ts.net:8443/",
		"int-9709/frontend (:30000)",
		"Dev filter: enabled",
		"sw ingress revoke shr_100_1",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("ingress share output missing %q:\n%s", want, stdout)
		}
	}

	// 2. Client-side validation rejects out-of-range TTLs and invalid scopes before daemon submission.
	if _, _, err := f.run(nil, "ingress", "share", "int-9709", "--ttl", "10s"); err == nil {
		t.Fatalf("expected --ttl 10s to fail client-side validation")
	}
	if _, _, err := f.run(nil, "ingress", "share", "int-9709", "--ttl", "48h"); err == nil {
		t.Fatalf("expected --ttl 48h to fail client-side validation")
	}
	if _, _, err := f.run(nil, "ingress", "share", "int-9709", "--scope", "lan"); err == nil {
		t.Fatalf("expected --scope lan to fail client-side validation")
	}
	if _, _, err := f.run(nil, "ingress", "share", "int-9709", "--port", "80"); err == nil {
		t.Fatalf("expected privileged --port 80 to fail client-side validation")
	}

	// 3. sw ingress shares reads the shares View (table + JSON) without submitting recurring sweep.
	f.views["shares"] = []map[string]any{{"current": sampleShare}}
	sharesOut, _, err := f.run(nil, "ingress", "shares")
	if err != nil {
		t.Fatalf("ingress shares failed: %v", err)
	}
	for _, want := range []string{"shr_100_1", "int-9709", "frontend(:30000)", "https://workstation.tail.ts.net:8443/", "tailnet", "active"} {
		if !strings.Contains(sharesOut, want) {
			t.Fatalf("ingress shares table missing %q:\n%s", want, sharesOut)
		}
	}

	// 4. sw ingress share -o json returns structured result.
	jsonOut, _, err := f.run(nil, "ingress", "share", "int-9709", "--port", "30000", "--allow-dev-paths", "-o", "json")
	if err != nil {
		t.Fatalf("ingress share -o json failed: %v", err)
	}
	var decoded ingressShareResult
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("invalid share JSON: %v\n%s", err, jsonOut)
	}
	if decoded.Share.ShareID != "shr_100_1" || decoded.Share.URL != "https://workstation.tail.ts.net:8443/" {
		t.Fatalf("unexpected decoded share JSON: %+v", decoded)
	}
	if f.submitted[1].Arguments["block_dev_paths"] != false || f.submitted[1].Arguments["port"] != float64(30000) {
		t.Fatalf("unexpected --allow-dev-paths/--port args: %+v", f.submitted[1].Arguments)
	}

	// 5. sw ingress revoke submits ingress.revoke.v1 and prints confirmation.
	f.opResult = map[string]any{
		"share_id": "shr_100_1",
		"revoked":  true,
		"rows":     []map[string]any{},
	}
	revOut, _, err := f.run(nil, "ingress", "revoke", "shr_100_1")
	if err != nil {
		t.Fatalf("ingress revoke failed: %v", err)
	}
	if len(f.submitted) != 3 || f.submitted[2].Capability != capability.IngressRevokeV1 {
		t.Fatalf("expected ingress.revoke.v1, got %+v", f.submitted)
	}
	if f.submitted[2].Arguments["share_id"] != "shr_100_1" {
		t.Fatalf("unexpected revoke args: %+v", f.submitted[2].Arguments)
	}
	if !strings.Contains(revOut, "revoked ingress share shr_100_1") {
		t.Fatalf("unexpected revoke output: %q", revOut)
	}
}

func TestIngressForkShareCommandValidatesAgainstSchema(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressShareCapabilities(t, f)

	forkedShare := map[string]any{
		"key":                "workstation/shr_200_1",
		"share_id":           "shr_200_1",
		"authority":          "workstation",
		"machine":            "int-9709-qa",
		"machine_generation": "gen-2",
		"service":            "frontend",
		"port":               30000,
		"provider":           "dns01-wildcard",
		"scope":              "tailnet",
		"url":                "https://int-9709-qa.dev.example.com:8443/",
		"https_port":         8443,
		"created_at":         "2026-12-02T00:00:00Z",
		"expires_at":         "2026-12-02T00:30:00Z",
		"block_dev_paths":    true,
		"stale":              false,
	}
	f.opResult = map[string]any{
		"source_machine":       "int-9709",
		"copy":                 "int-9709-qa",
		"revoked_destinations": []string{"gitlab", "aws"},
		"share":                forkedShare,
		"rows":                 []map[string]any{forkedShare},
	}

	stdout, _, err := f.run(
		nil,
		"ingress", "share", "int-9709", "frontend",
		"--fork", "--fork-name", "int-9709-qa",
		"--revoke-access", "gitlab,aws",
		"--provider", "dns01-wildcard",
		"--ttl", "30m",
	)
	if err != nil {
		t.Fatalf("ingress share --fork failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressForkShareV1 {
		t.Fatalf("expected ingress.fork-share.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["machine"] != "int-9709" || args["copy"] != "int-9709-qa" || args["provider"] != "dns01-wildcard" || args["ttl_seconds"] != float64(1800) {
		t.Fatalf("unexpected fork-share args: %+v", args)
	}
	for _, want := range []string{
		"Source:     int-9709 -> forked copy int-9709-qa",
		"Revoked:    gitlab, aws",
		"https://int-9709-qa.dev.example.com:8443/",
		"sw ingress revoke shr_200_1",
		"sw machine destroy int-9709-qa",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("fork-share output missing %q:\n%s", want, stdout)
		}
	}

	// Refuses --fork-name matching source machine before daemon submission.
	if _, _, err := f.run(nil, "ingress", "share", "int-9709", "--fork-name", "int-9709"); err == nil {
		t.Fatalf("expected --fork-name equal to machine name to fail validation")
	}
}
