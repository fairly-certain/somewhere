package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestMachineListFallsBackToFleetTicketWhenSummaryHasEmptyClaims(t *testing.T) {
	f := startExecFakeDaemon(t)
	now := time.Now().UTC()
	f.machinesCoverage = []contract.CoverageEntry{
		{Source: f.rows[0].ProviderInstance, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent, ObservedAt: &now},
	}
	f.rows[0].Resource.ID = "res_firecracker_int-9719"
	f.rows[0].Fleet.Name = "int-9719"
	f.rows[0].Fleet.Ticket = "INT-9719"
	// swd emits a root row in machine-summary even when no claims exist yet.
	f.summaryRows = []map[string]any{
		{
			"walk": "machine-summary",
			"root": map[string]any{
				"subject": "res_firecracker_int-9719",
				"kind":    "machine",
				"claims":  map[string]any{},
			},
		},
	}

	out, _, err := f.run("", "machine", "list", "--no-color")
	if err != nil {
		t.Fatalf("machine list: %v", err)
	}
	if !strings.Contains(out, "INT-9719") {
		t.Fatalf("expected fleet ticket fallback INT-9719 in machine list, got:\n%s", out)
	}
}

func TestMachineListAllIncludesRuntimeVMsAndDeduplicatesManagedIDs(t *testing.T) {
	f := startExecFakeDaemon(t)
	now := time.Now().UTC()
	f.machinesCoverage = []contract.CoverageEntry{
		{Source: f.rows[0].ProviderInstance, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent, ObservedAt: &now},
	}
	f.rows[0].ExternalID = "31aedc0b576627b1f03651687abf20ef"
	f.rows[0].Fleet.Name = "int-9719"
	f.rows[0].Fleet.Ticket = "INT-9719"

	started := now.Add(-5 * time.Minute)
	prev := observeRuntimeMachines
	t.Cleanup(func() { observeRuntimeMachines = prev })
	observeRuntimeMachines = func(_ context.Context, _ *globalOptions) []runtimeMachineEntry {
		return parseRuntimeObservations(`{
			"machines": [
				{
					"machine": {
						"id": "31aedc0b576627b1f03651687abf20ef",
						"architecture": "amd64",
						"guest_user": "dev",
						"spec": {"purpose": "generation-clone", "name": "int-9719"}
					},
					"state": "running",
					"address": "172.30.240.3"
				},
				{
					"machine": {
						"id": "73945acad48e218c92cac2249a4a8f3c",
						"architecture": "amd64",
						"guest_user": "dev",
						"spec": {"purpose": "base-verification", "name": "fc-base-verify-0"}
					},
					"state": "running",
					"attempt_started_at": "`+started.Format(time.RFC3339Nano)+`"
				},
				{
					"machine": {
						"id": "b764194c083469f820904509dcc0653e",
						"architecture": "amd64",
						"guest_user": "dev",
						"spec": {"purpose": "base-builder", "name": "fc-base-builder"}
					},
					"state": "stopped"
				}
			]
		}`, "workstation")
	}

	tableOut, _, err := f.run("", "machine", "list", "--all", "--no-color")
	if err != nil {
		t.Fatalf("machine list --all: %v", err)
	}
	for _, want := range []string{
		"PURPOSE", "HOST",
		"int-9719", "development", "INT-9719",
		"fc-base-verify-0", "base-verification", "running", "5m",
		"fc-base-builder", "base-builder", "stopped",
	} {
		if !strings.Contains(tableOut, want) {
			t.Fatalf("machine list --all missing %q:\n%s", want, tableOut)
		}
	}
	if strings.Count(tableOut, "int-9719") != 1 {
		t.Fatalf("expected managed int-9719 to be deduplicated once, got:\n%s", tableOut)
	}

	jsonOut, _, err := f.run("", "machine", "list", "--all", "-o", "json")
	if err != nil {
		t.Fatalf("machine list --all -o json: %v", err)
	}
	var records []dashboard.MachineRecord
	if err := json.Unmarshal([]byte(jsonOut), &records); err != nil {
		t.Fatalf("decode machine list --all json: %v\n%s", err, jsonOut)
	}
	if len(records) != 3 {
		t.Fatalf("expected 3 records (1 managed + 2 unmanaged runtime), got %d: %+v", len(records), records)
	}
	if records[0].Unmanaged || records[0].Purpose != "development" {
		t.Fatalf("unexpected managed record: %+v", records[0])
	}
	if !records[1].Unmanaged || records[1].Purpose != "base-verification" || records[1].State != "running" {
		t.Fatalf("unexpected verification record: %+v", records[1])
	}
}

func TestFormatMachineAgePrefersObservedAtOverLastSeen(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	observed := now.Add(-12 * time.Minute)
	lastSeen := now.Add(-2 * time.Second)
	row := viewMachine{
		ObservedAt: &observed,
		LastSeen:   &lastSeen,
	}
	if got := formatMachineAge(row, now); got != "12m" {
		t.Fatalf("formatMachineAge = %q, want 12m", got)
	}
}
