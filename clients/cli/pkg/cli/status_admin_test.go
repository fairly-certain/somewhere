package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func TestStatusReadinessBurnRateAndPeers(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "boat", "current": map[string]any{
			"host": "local", "machine": "boat/app", "provider_instance": "boat", "observed": "running",
			"fleet": map[string]any{"name": "app", "provider": "boat", "state": "running"},
		}},
	}
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{
			"instance": "boat", "kind": "boat", "health": "ok", "primary": true,
			"host_pressure": map[string]any{"band": "cool", "cpu_load_ratio": 0.25, "mem_available_mib": 16384, "active_heavy_jobs": 0},
			"economics": map[string]any{
				"billing_model": "payg",
				"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.14}},
			},
		}},
	}
	f.views["claims"] = []map[string]any{
		{"current": map[string]any{"subject": "boat/app", "type": "service.slot", "owner": "dmn_1", "object": map[string]any{"slot": "api"}}},
		{"current": map[string]any{"subject": "boat/app", "type": "service.slot", "owner": "dmn_1", "object": map[string]any{"slot": "web"}}},
	}
	f.views["conditions"] = []map[string]any{
		{"current": map[string]any{"subject": "boat/app#api", "kind": "ready.v1", "holds": true}},
	}
	f.views["peers"] = []map[string]any{
		{"daemon": "dmn_peer1", "node": "macbook", "display_name": "macbook"},
	}

	stdout, _, err := f.run(nil, "ps")
	if err != nil {
		t.Fatalf("ps (status alias) failed: %v", err)
	}
	for _, want := range []string{"Burn rate: $0.14/hr", "HostPressure: band=cool", "Peers: macbook", "api", "ready", "web", "listening"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("status output missing %q:\n%s", want, stdout)
		}
	}

	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid status JSON: %v\n%s", err, jsonOut)
	}
	if report.BurnRatePerHr != 0.14 || len(report.Services) != 2 {
		t.Fatalf("unexpected status report: %+v", report)
	}
}

func TestStatusDisplaysCloudProviderConcurrency(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "boat", "current": map[string]any{
			"host": "local", "machine": "boat/worker-1", "provider_instance": "boat", "observed": "running",
			"fleet": map[string]any{"name": "worker-1", "provider": "boat", "state": "running"},
		}},
		{"source": "local", "current": map[string]any{
			"host": "local", "machine": "firecracker/int-9054", "provider_instance": "local", "observed": "running",
			"fleet": map[string]any{"name": "int-9054", "provider": "firecracker", "state": "running"},
		}},
	}
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{
			"instance": "boat", "kind": "boat", "health": "ok",
			"economics": map[string]any{
				"billing_model": "payg",
				"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.14}},
				"quotas": map[string]any{
					"active_sandboxes": map[string]any{"used": 3, "limit": 100},
				},
			},
		}},
		{"current": map[string]any{
			"instance": "local", "kind": "firecracker", "health": "ok",
			"economics": map[string]any{"billing_model": "local_free"},
		}},
	}
	f.views["compute-brief"] = []map[string]any{
		{"current": map[string]any{
			"host": map[string]any{"band": "cool", "cpu_load_ratio": 0.2, "mem_available_mib": 16384, "active_heavy_jobs": 0},
			"active_pools": []any{
				map[string]any{"pool": "daytona", "kind": "daytona", "billing_model": "included_pool", "running": "2/10"},
			},
		}},
	}

	stdout, _, err := f.run(nil, "status")
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if !strings.Contains(stdout, "Providers: boat: 3/100 running, daytona: 2/10 running") {
		t.Fatalf("expected cloud provider concurrency summary in status output, got:\n%s", stdout)
	}
	if strings.Contains(stdout, "firecracker:") {
		t.Fatalf("local provider must not appear in cloud concurrency line:\n%s", stdout)
	}

	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid status json: %v\n%s", err, jsonOut)
	}
	if len(report.Providers) != 2 ||
		report.Providers[0] != (statusProviderConcurrency{Provider: "boat", Kind: "boat", Running: 3, Limit: 100}) ||
		report.Providers[1] != (statusProviderConcurrency{Provider: "daytona", Kind: "daytona", Running: 2, Limit: 10}) {
		t.Fatalf("unexpected report.Providers: %+v", report.Providers)
	}
}

func TestStatusDeduplicatesFederatedSharedCloudMachinesAndBurnRate(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "dmn_peer/boat", "owner": "dmn_peer", "owner_freshness": "current", "current": map[string]any{
			"host": "macbook", "machine": "boat/app", "provider_instance": "boat", "external_id": "bx_app1", "observed": "running",
			"fleet": map[string]any{"name": "app", "provider": "boat", "state": "running"},
		}},
		{"source": "boat", "owner": "dmn_local", "owner_freshness": "current", "current": map[string]any{
			"host": "linux", "machine": "boat/app", "provider_instance": "boat", "external_id": "bx_app1", "observed": "running",
			"fleet": map[string]any{"name": "app", "provider": "boat", "state": "running"},
		}},
		{"source": "daytona", "owner": "dmn_local", "owner_freshness": "current", "current": map[string]any{
			"host": "linux", "machine": "daytona/worker", "provider_instance": "daytona", "external_id": "dy_worker1", "observed": "running",
			"fleet": map[string]any{"name": "worker", "provider": "daytona", "state": "running"},
		}},
		{"source": "dmn_peer/daytona", "owner": "dmn_peer", "owner_freshness": "current", "current": map[string]any{
			"host": "macbook", "machine": "daytona/worker", "provider_instance": "daytona", "external_id": "dy_worker1", "observed": "running",
			"fleet": map[string]any{"name": "worker", "provider": "daytona", "state": "running"},
		}},
		{"source": "local", "owner": "dmn_local", "current": map[string]any{
			"host": "linux", "machine": "firecracker/dev", "provider_instance": "local", "observed": "running",
			"fleet": map[string]any{"name": "dev", "provider": "firecracker", "state": "running"},
		}},
		{"source": "dmn_peer/local", "owner": "dmn_peer", "current": map[string]any{
			"host": "macbook", "machine": "apple/dev", "provider_instance": "local", "observed": "running",
			"fleet": map[string]any{"name": "dev", "provider": "apple", "state": "running"},
		}},
	}
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{
			"instance": "boat", "kind": "boat", "health": "ok",
			"economics": map[string]any{
				"billing_model": "payg",
				"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.14}},
			},
		}},
		{"current": map[string]any{
			"instance": "daytona", "kind": "daytona", "health": "ok",
			"economics": map[string]any{
				"billing_model": "payg",
				"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.17}},
			},
		}},
	}

	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid status json: %v\n%s", err, jsonOut)
	}
	if len(report.Workspaces) != 4 {
		t.Fatalf("expected 4 deduplicated workspaces (boat/app, daytona/worker, firecracker/dev, apple/dev), got %d: %+v", len(report.Workspaces), report.Workspaces)
	}
	if report.BurnRatePerHr < 0.309 || report.BurnRatePerHr > 0.311 {
		t.Fatalf("expected burn rate $0.31/hr (not doubled), got %.4f", report.BurnRatePerHr)
	}
	for _, p := range report.Providers {
		if p.Running != 1 {
			t.Fatalf("expected deduplicated running count 1 for provider %s, got %+v", p.Provider, p)
		}
	}
}

func TestStatusDoesNotDeduplicateEmptyExternalIDAndTieBreaksDeterministically(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "daytona", "owner": "dmn_local", "owner_freshness": "current", "current": map[string]any{
			"host": "linux", "machine": "daytona/no-id", "provider_instance": "daytona", "observed": "running",
			"fleet": map[string]any{"name": "no-id", "provider": "daytona", "state": "running"},
		}},
		{"source": "dmn_peer/daytona", "owner": "dmn_peer", "owner_freshness": "current", "current": map[string]any{
			"host": "macbook", "machine": "daytona/no-id", "provider_instance": "daytona", "observed": "running",
			"fleet": map[string]any{"name": "no-id", "provider": "daytona", "state": "running"},
		}},
	}
	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid status json: %v\n%s", err, jsonOut)
	}
	if len(report.Workspaces) != 2 {
		t.Fatalf("empty ExternalID cloud rows must NOT be deduplicated; got %d workspaces: %+v", len(report.Workspaces), report.Workspaces)
	}

	// Peer-only rows with matching non-empty ExternalID tie-break deterministically by Owner/Source regardless of order.
	rowA := viewMachine{
		Owner: "dmn_peer_a", Source: "dmn_peer_a/boat", OwnerFreshness: "current",
		Machine: "boat/shared", ProviderInstance: "boat", ExternalID: "bx_same",
	}
	rowB := viewMachine{
		Owner: "dmn_peer_b", Source: "dmn_peer_b/boat", OwnerFreshness: "current",
		Machine: "boat/shared", ProviderInstance: "boat", ExternalID: "bx_same",
	}
	firstOrder := dedupeStatusMachineRows(machinesView{rows: []viewMachine{rowA, rowB}})
	secondOrder := dedupeStatusMachineRows(machinesView{rows: []viewMachine{rowB, rowA}})
	if len(firstOrder) != 1 || len(secondOrder) != 1 || firstOrder[0].Owner != "dmn_peer_a" || secondOrder[0].Owner != "dmn_peer_a" {
		t.Fatalf("expected deterministic peer tie-break to pick dmn_peer_a in both orders, got first=%+v second=%+v", firstOrder, secondOrder)
	}
}

func TestProviderAllowanceAndAdminClaimSubcommands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["providers"] = []map[string]any{
		{"current": map[string]any{
			"instance": "boat", "kind": "boat", "health": "ok", "resources": 2,
			"economics": map[string]any{
				"billing_model": "included_pool",
				"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.20}},
				"allowance":     map[string]any{"included_remaining_usd": 12.50, "included_total_usd": 20.00},
			},
		}},
	}

	out, _, err := f.run(nil, "provider", "allowance", "--shards", "4", "--max-lease-hours", "0.5", "-o", "json")
	if err != nil {
		t.Fatalf("provider allowance failed: %v", err)
	}
	var rows []providerAllowanceRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("invalid allowance JSON: %v\n%s", err, out)
	}
	// 0.20 * 0.5 * 4 = 0.40
	if len(rows) != 1 || rows[0].EstimatedRunCostUSD < 0.399 || rows[0].EstimatedRunCostUSD > 0.401 {
		t.Fatalf("unexpected allowance rows: %+v", rows)
	}

	// admin claim assert & retract
	if _, _, err := f.run(nil, "admin", "claim", "assert", "res_1", "label", "focus"); err != nil {
		t.Fatalf("admin claim assert failed: %v", err)
	}
	if _, _, err := f.run(nil, "admin", "claim", "retract", "res_1", "label", "focus"); err != nil {
		t.Fatalf("admin claim retract failed: %v", err)
	}
	if len(f.submitted) != 2 || f.submitted[0].Capability != capability.ClaimsAssertV1 || f.submitted[1].Capability != capability.ClaimsRetractV1 {
		t.Fatalf("unexpected claim intents: %+v", f.submitted)
	}
}

func TestDoctorPrintsPucaNoteWhenFaultsAndPucaMounted(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["readiness"] = []map[string]any{
		{"key": "daemon#docker", "subject": "daemon", "step": "docker", "holds": false, "detail": "docker socket unreachable"},
	}
	schemaDigest := ""
	for d := range f.schemas {
		schemaDigest = d
		break
	}
	f.registryEntries = append(f.registryEntries, map[string]any{
		"capability":       "puca.diagnose.v1",
		"summary":          "Diagnose faults",
		"bundle":           "fairly-certain/puca@0.1.0",
		"visibility":       "shared",
		"generation":       map[string]any{"registry": 1},
		"host":             "bundle",
		"effect":           "repeatable_read",
		"schema_in":        schemaDigest,
		"schema_out":       schemaDigest,
		"max_result_bytes": 4096,
		"selection":        map[string]any{},
		"prerequisites":    []any{},
		"availability":     map[string]any{"supported": true, "available": true},
		"cli":              map[string]any{"path": []string{"puca", "diagnose"}},
	})

	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out:           &stdout,
		ErrOut:        &stderr,
		DaemonSocket:  f.socket,
		IntentDir:     f.intentsDir,
		MountRegistry: true,
	})
	cmd.SetArgs([]string{"doctor"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("doctor failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "puca") {
		t.Fatalf("expected 1-line puca note on non-trivial fault, got:\n%s", stdout.String())
	}
}

func TestStatusSurfacesFailedModulesInAttentionWithRemediationHint(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{}
	f.views["modules"] = []map[string]any{
		{
			"bundle":  "acme-pack",
			"state":   "failed",
			"reason":  "SW_EXTENSION_DIGEST",
			"detail":  "executable sha256 mismatch",
			"context": "vsware",
		},
		{
			"bundle": "healthy-pack",
			"state":  "running",
		},
	}

	stdout, _, err := f.run(nil, "status")
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	for _, want := range []string{
		"Attention (1):",
		"bundle acme-pack failed to start",
		"SW_EXTENSION_DIGEST",
		"sw admin bundle update acme-pack --offline --yes",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("status output missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "healthy-pack") {
		t.Fatalf("healthy module should not appear in Attention:\n%s", stdout)
	}

	// Verify deduplication when daemon issues View already emits the exact same module issue ID.
	f.views["issues"] = []map[string]any{
		{
			"id":       "module:acme-pack:vsware:start-failed",
			"category": "module",
			"severity": "warn",
			"context":  "vsware",
			"title":    "bundle acme-pack failed to start",
			"detail":   "SW_EXTENSION_DIGEST: executable sha256 mismatch",
			"hint":     "reinstall or repair acme-pack: sw admin bundle update acme-pack --offline --yes",
		},
	}
	jsonOut, _, err := f.run(nil, "status", "-o", "json")
	if err != nil {
		t.Fatalf("status -o json failed: %v", err)
	}
	var report statusReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, jsonOut)
	}
	count := 0
	for _, issue := range report.Issues {
		if issue.ID == "module:acme-pack:vsware:start-failed" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected deduplicated module issue count=1, got %d: %+v", count, report.Issues)
	}
}
